using System.Diagnostics;
using System.Net.Http.Json;
using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages external HTTP callout definitions and executes callouts
/// during authentication flows. Uses <see cref="IHttpClientFactory"/> for
/// HTTP calls with timeout enforcement and retry with exponential backoff.
/// </summary>
public sealed class ExternalCalloutService : IExternalCalloutService
{
    private readonly GatekeeperDbContext _db;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<ExternalCalloutService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="ExternalCalloutService"/>.
    /// </summary>
    public ExternalCalloutService(
        GatekeeperDbContext db,
        IHttpClientFactory httpClientFactory,
        IEventPublisher eventPublisher,
        ILogger<ExternalCalloutService> logger)
    {
        _db = db;
        _httpClientFactory = httpClientFactory;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<ExternalCalloutResult> ExecuteAsync(
        ExternalCalloutDefinition callout, object payload, CancellationToken ct)
    {
        Stopwatch stopwatch = Stopwatch.StartNew();

        int maxAttempts = Math.Max(1, callout.MaxRetries + 1);

        for (int attempt = 1; attempt <= maxAttempts; attempt++)
        {
            try
            {
                HttpClient httpClient = _httpClientFactory.CreateClient("ExternalCallouts");

                // Apply custom headers
                if (!string.IsNullOrWhiteSpace(callout.CustomHeadersJson))
                {
                    try
                    {
                        Dictionary<string, string>? headers =
                            JsonSerializer.Deserialize<Dictionary<string, string>>(callout.CustomHeadersJson);
                        if (headers is not null)
                        {
                            foreach (KeyValuePair<string, string> header in headers)
                            {
                                httpClient.DefaultRequestHeaders.TryAddWithoutValidation(header.Key, header.Value);
                            }
                        }
                    }
                    catch (JsonException ex)
                    {
                        _logger.LogWarning(ex, "Failed to parse custom headers for callout {CalloutId}", callout.Id);
                    }
                }

                // Enforce timeout via CancellationTokenSource
                using var timeoutCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(callout.TimeoutMs));
                using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);

                HttpResponseMessage response = await httpClient.PostAsJsonAsync(
                    callout.Url, payload, linkedCts.Token);

                stopwatch.Stop();
                string? responseBody = null;
                try
                {
                    responseBody = await response.Content.ReadAsStringAsync(linkedCts.Token);
                }
                catch
                {
                    // Response body read failure is non-fatal
                }

                bool success = response.IsSuccessStatusCode;
                var result = new ExternalCalloutResult(
                    Success: success,
                    HttpStatusCode: (int)response.StatusCode,
                    ResponseBody: responseBody,
                    ErrorMessage: success ? null : $"HTTP {(int)response.StatusCode} {response.ReasonPhrase}",
                    Duration: stopwatch.Elapsed);

                await PublishEventAsync(
                    success ? EventType.ExternalCalloutExecuted : EventType.ExternalCalloutFailed,
                    callout, result, ct);

                return result;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                // Timeout occurred
                if (attempt == maxAttempts)
                {
                    stopwatch.Stop();
                    var timeoutResult = new ExternalCalloutResult(
                        Success: false,
                        HttpStatusCode: null,
                        ResponseBody: null,
                        ErrorMessage: $"Callout timed out after {callout.TimeoutMs}ms",
                        Duration: stopwatch.Elapsed);

                    await PublishEventAsync(EventType.ExternalCalloutFailed, callout, timeoutResult, ct);
                    return timeoutResult;
                }

                _logger.LogWarning(
                    "Callout {CalloutId} ({CalloutName}) timed out on attempt {Attempt}/{MaxAttempts}",
                    callout.Id, callout.Name, attempt, maxAttempts);
            }
            catch (HttpRequestException ex)
            {
                if (attempt == maxAttempts)
                {
                    stopwatch.Stop();
                    var errorResult = new ExternalCalloutResult(
                        Success: false,
                        HttpStatusCode: null,
                        ResponseBody: null,
                        ErrorMessage: ex.Message,
                        Duration: stopwatch.Elapsed);

                    await PublishEventAsync(EventType.ExternalCalloutFailed, callout, errorResult, ct);
                    return errorResult;
                }

                _logger.LogWarning(ex,
                    "Callout {CalloutId} ({CalloutName}) failed on attempt {Attempt}/{MaxAttempts}",
                    callout.Id, callout.Name, attempt, maxAttempts);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                if (attempt == maxAttempts)
                {
                    stopwatch.Stop();
                    var errorResult = new ExternalCalloutResult(
                        Success: false,
                        HttpStatusCode: null,
                        ResponseBody: null,
                        ErrorMessage: ex.Message,
                        Duration: stopwatch.Elapsed);

                    await PublishEventAsync(EventType.ExternalCalloutFailed, callout, errorResult, ct);
                    return errorResult;
                }

                _logger.LogWarning(ex,
                    "Callout {CalloutId} ({CalloutName}) failed on attempt {Attempt}/{MaxAttempts}",
                    callout.Id, callout.Name, attempt, maxAttempts);
            }

            // Exponential backoff between retries: 100ms, 200ms, 400ms, ...
            if (attempt < maxAttempts)
            {
                int delayMs = 100 * (1 << (attempt - 1));
                await Task.Delay(delayMs, ct);
            }
        }

        // Should not be reached, but provide a fallback
        stopwatch.Stop();
        return new ExternalCalloutResult(
            Success: false,
            HttpStatusCode: null,
            ResponseBody: null,
            ErrorMessage: "All retry attempts exhausted.",
            Duration: stopwatch.Elapsed);
    }

    /// <inheritdoc />
    public async Task ExecuteAllForTriggerAsync(string triggerPoint, object payload, CancellationToken ct)
    {
        List<ExternalCalloutDefinition> callouts = await _db.ExternalCalloutDefinitions
            .AsNoTracking()
            .Where(c => c.IsActive && c.TriggerPoint == triggerPoint)
            .ToListAsync(ct);

        foreach (ExternalCalloutDefinition callout in callouts)
        {
            if (callout.IsAsync)
            {
                // Fire-and-forget for async callouts
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await ExecuteAsync(callout, payload, CancellationToken.None);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogError(ex,
                            "Async callout {CalloutId} ({CalloutName}) failed unexpectedly",
                            callout.Id, callout.Name);
                    }
                }, CancellationToken.None);
            }
            else
            {
                await ExecuteAsync(callout, payload, ct);
            }
        }
    }

    /// <inheritdoc />
    public async Task<List<ExternalCalloutDefinition>> ListAsync(Guid? tenantId, CancellationToken ct)
    {
        IQueryable<ExternalCalloutDefinition> query = _db.ExternalCalloutDefinitions.AsNoTracking();

        if (tenantId.HasValue)
        {
            query = query.Where(c => c.TenantId == tenantId.Value);
        }

        return await query.OrderByDescending(c => c.CreatedAt).ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<ExternalCalloutDefinition> CreateAsync(ExternalCalloutDefinition definition, CancellationToken ct)
    {
        definition.Id = Guid.NewGuid();
        definition.CreatedAt = DateTime.UtcNow;

        _db.ExternalCalloutDefinitions.Add(definition);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Created external callout {CalloutId} ({CalloutName}) for trigger point {TriggerPoint}",
            definition.Id, definition.Name, definition.TriggerPoint);

        return definition;
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        ExternalCalloutDefinition? callout = await _db.ExternalCalloutDefinitions
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (callout is not null)
        {
            _db.ExternalCalloutDefinitions.Remove(callout);
            await _db.SaveChangesAsync(ct);

            _logger.LogInformation(
                "Deleted external callout {CalloutId} ({CalloutName})",
                callout.Id, callout.Name);
        }
    }

    private async Task PublishEventAsync(
        EventType eventType,
        ExternalCalloutDefinition callout,
        ExternalCalloutResult result,
        CancellationToken ct)
    {
        try
        {
            await _eventPublisher.PublishAsync(new DomainEvent(
                Id: Guid.NewGuid(),
                EventType: eventType,
                TenantId: callout.TenantId,
                ActorType: ActorType.System,
                ActorId: null,
                TargetType: "ExternalCallout",
                TargetId: callout.Id.ToString(),
                Timestamp: DateTimeOffset.UtcNow,
                CorrelationId: null,
                Data: new Dictionary<string, object>
                {
                    ["calloutName"] = callout.Name,
                    ["triggerPoint"] = callout.TriggerPoint,
                    ["url"] = callout.Url,
                    ["success"] = result.Success,
                    ["durationMs"] = result.Duration.TotalMilliseconds,
                    ["errorMessage"] = result.ErrorMessage ?? string.Empty
                }
            ), ct);
        }
        catch (Exception ex)
        {
            // Event publishing failure should not break callout execution.
            _logger.LogWarning(ex, "Failed to publish {EventType} event for callout {CalloutId}",
                eventType, callout.Id);
        }
    }
}
