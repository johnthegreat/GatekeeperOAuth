using System.Diagnostics;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Hooks;

/// <summary>
/// Executes hooks by sending HTTP POST requests to the configured URL.
/// Signs payloads with HMAC-SHA256, retries with exponential backoff,
/// and logs each execution attempt to the database.
/// </summary>
public sealed class HttpHookExecutor : IHookExecutor
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<HttpHookExecutor> _logger;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    /// <summary>
    /// Initializes a new instance of <see cref="HttpHookExecutor"/>.
    /// </summary>
    /// <param name="httpClientFactory">Factory for creating HTTP clients.</param>
    /// <param name="db">Database context for logging execution attempts.</param>
    /// <param name="logger">Logger instance.</param>
    public HttpHookExecutor(
        IHttpClientFactory httpClientFactory,
        GatekeeperDbContext db,
        ILogger<HttpHookExecutor> logger)
    {
        _httpClientFactory = httpClientFactory;
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<HookExecutionResult> ExecuteAsync(
        HookDefinition hook,
        HookPayload payload,
        CancellationToken ct)
    {
        string payloadJson = JsonSerializer.Serialize(payload, JsonOptions);
        HookExecutionResult? lastResult = null;

        int maxAttempts = Math.Max(1, hook.MaxRetries + 1);
        for (int attempt = 1; attempt <= maxAttempts; attempt++)
        {
            if (attempt > 1)
            {
                // Exponential backoff: 1s, 2s, 4s, ...
                int delayMs = (int)Math.Pow(2, attempt - 2) * 1000;
                _logger.LogDebug(
                    "Hook {HookId} attempt {Attempt}/{MaxAttempts} — waiting {DelayMs}ms before retry",
                    hook.Id, attempt, maxAttempts, delayMs);
                await Task.Delay(delayMs, ct);
            }

            lastResult = await ExecuteSingleAttemptAsync(hook, payloadJson, payload.EventType, attempt, ct);

            // Log the execution attempt to database
            var execution = new HookExecution
            {
                Id = Guid.NewGuid(),
                HookDefinitionId = hook.Id,
                EventType = hook.EventType,
                PayloadJson = payloadJson,
                HttpStatusCode = lastResult.HttpStatusCode,
                ResponseBody = TruncateResponseBody(lastResult.ResponseBody),
                Success = lastResult.Success,
                AttemptNumber = attempt,
                ErrorMessage = lastResult.ErrorMessage,
                ExecutedAt = DateTime.UtcNow,
                Duration = lastResult.Duration
            };

            _db.HookExecutions.Add(execution);
            await _db.SaveChangesAsync(ct);

            if (lastResult.Success)
            {
                _logger.LogInformation(
                    "Hook {HookId} ({HookName}) executed successfully on attempt {Attempt}",
                    hook.Id, hook.Name, attempt);
                return lastResult;
            }

            _logger.LogWarning(
                "Hook {HookId} ({HookName}) attempt {Attempt}/{MaxAttempts} failed: {Error}",
                hook.Id, hook.Name, attempt, maxAttempts, lastResult.ErrorMessage);
        }

        _logger.LogError(
            "Hook {HookId} ({HookName}) failed after {MaxAttempts} attempts",
            hook.Id, hook.Name, maxAttempts);

        return lastResult!;
    }

    /// <summary>
    /// Executes a single HTTP POST attempt to the hook URL.
    /// </summary>
    private async Task<HookExecutionResult> ExecuteSingleAttemptAsync(
        HookDefinition hook,
        string payloadJson,
        string eventType,
        int attemptNumber,
        CancellationToken ct)
    {
        Stopwatch stopwatch = Stopwatch.StartNew();

        try
        {
            HttpClient httpClient = _httpClientFactory.CreateClient("HookExecutor");
            httpClient.Timeout = TimeSpan.FromSeconds(hook.TimeoutSeconds);

            using var request = new HttpRequestMessage(HttpMethod.Post, hook.Url);
            request.Content = new StringContent(payloadJson, Encoding.UTF8, "application/json");

            // Standard hook delivery headers
            Guid deliveryId = Guid.NewGuid();
            request.Headers.Add("X-Gatekeeper-Event", eventType);
            request.Headers.Add("X-Gatekeeper-Delivery", deliveryId.ToString());
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            // HMAC-SHA256 signature if secret is configured
            if (!string.IsNullOrEmpty(hook.SecretHash))
            {
                string signature = ComputeHmacSignature(payloadJson, hook.SecretHash);
                request.Headers.Add("X-Gatekeeper-Signature", $"sha256={signature}");
            }

            HttpResponseMessage response = await httpClient.SendAsync(request, ct);
            stopwatch.Stop();

            string? responseBody = null;
            try
            {
                responseBody = await response.Content.ReadAsStringAsync(ct);
            }
            catch
            {
                // Ignore response body read failures
            }

            bool isSuccess = (int)response.StatusCode >= 200 && (int)response.StatusCode < 300;

            return new HookExecutionResult(
                Success: isSuccess,
                HttpStatusCode: (int)response.StatusCode,
                ResponseBody: responseBody,
                ErrorMessage: isSuccess ? null : $"HTTP {(int)response.StatusCode} {response.ReasonPhrase}",
                Duration: stopwatch.Elapsed);
        }
        catch (TaskCanceledException ex) when (!ct.IsCancellationRequested)
        {
            stopwatch.Stop();
            return new HookExecutionResult(
                Success: false,
                HttpStatusCode: 0,
                ResponseBody: null,
                ErrorMessage: $"Request timed out after {hook.TimeoutSeconds}s: {ex.Message}",
                Duration: stopwatch.Elapsed);
        }
        catch (HttpRequestException ex)
        {
            stopwatch.Stop();
            return new HookExecutionResult(
                Success: false,
                HttpStatusCode: 0,
                ResponseBody: null,
                ErrorMessage: $"HTTP request failed: {ex.Message}",
                Duration: stopwatch.Elapsed);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            stopwatch.Stop();
            _logger.LogError(ex,
                "Unexpected error executing hook {HookId} attempt {Attempt}",
                hook.Id, attemptNumber);
            return new HookExecutionResult(
                Success: false,
                HttpStatusCode: 0,
                ResponseBody: null,
                ErrorMessage: $"Unexpected error: {ex.Message}",
                Duration: stopwatch.Elapsed);
        }
    }

    /// <summary>
    /// Computes an HMAC-SHA256 signature for the given payload using the secret hash.
    /// The secret hash is used directly as the HMAC key for signature computation.
    /// </summary>
    private static string ComputeHmacSignature(string payload, string secret)
    {
        byte[] keyBytes = Encoding.UTF8.GetBytes(secret);
        byte[] payloadBytes = Encoding.UTF8.GetBytes(payload);
        byte[] hash = HMACSHA256.HashData(keyBytes, payloadBytes);
        return Convert.ToHexStringLower(hash);
    }

    /// <summary>
    /// Truncates the response body to fit within the database column limit.
    /// </summary>
    private static string? TruncateResponseBody(string? responseBody)
    {
        if (responseBody is null) return null;
        return responseBody.Length > 8000 ? responseBody[..8000] : responseBody;
    }
}
