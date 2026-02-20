using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;
using System.Text;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Generic HTTP POST webhook trigger. Sends event payloads to arbitrary
/// HTTP endpoints with configurable headers and automatic retry.
/// </summary>
public sealed class WebhookTrigger : IServerlessTrigger
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<WebhookTrigger> _logger;

    private const int MaxRetries = 3;
    private static readonly TimeSpan RetryDelay = TimeSpan.FromSeconds(2);

    /// <inheritdoc />
    public string TriggerType => "Webhook";

    /// <summary>
    /// Initializes a new instance of <see cref="WebhookTrigger"/>.
    /// </summary>
    public WebhookTrigger(
        IHttpClientFactory httpClientFactory,
        ILogger<WebhookTrigger> logger)
    {
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<TriggerInvocationResult> InvokeAsync(
        string endpointUrl,
        string eventPayload,
        IDictionary<string, string>? headers,
        CancellationToken ct)
    {
        using HttpClient client = _httpClientFactory.CreateClient("ServerlessTrigger");

        for (int attempt = 0; attempt <= MaxRetries; attempt++)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, endpointUrl)
                {
                    Content = new StringContent(eventPayload, Encoding.UTF8, "application/json")
                };

                if (headers is not null)
                {
                    foreach ((string key, string value) in headers)
                        request.Headers.TryAddWithoutValidation(key, value);
                }

                HttpResponseMessage response = await client.SendAsync(request, ct);
                string body = await response.Content.ReadAsStringAsync(ct);

                if (response.IsSuccessStatusCode)
                {
                    _logger.LogDebug(
                        "Webhook trigger to {Url} succeeded with status {StatusCode}",
                        endpointUrl, (int)response.StatusCode);

                    return new TriggerInvocationResult(
                        Success: true,
                        StatusCode: (int)response.StatusCode,
                        ResponseBody: body,
                        ErrorMessage: null);
                }

                _logger.LogWarning(
                    "Webhook trigger to {Url} returned {StatusCode} on attempt {Attempt}",
                    endpointUrl, (int)response.StatusCode, attempt + 1);

                if (attempt == MaxRetries)
                {
                    return new TriggerInvocationResult(
                        Success: false,
                        StatusCode: (int)response.StatusCode,
                        ResponseBody: body,
                        ErrorMessage: $"HTTP {(int)response.StatusCode} after {MaxRetries + 1} attempts");
                }
            }
            catch (Exception ex) when (attempt < MaxRetries)
            {
                _logger.LogWarning(ex,
                    "Webhook trigger to {Url} failed on attempt {Attempt}, retrying",
                    endpointUrl, attempt + 1);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Webhook trigger to {Url} failed after all retries", endpointUrl);
                return new TriggerInvocationResult(
                    Success: false,
                    StatusCode: null,
                    ResponseBody: null,
                    ErrorMessage: ex.Message);
            }

            await Task.Delay(RetryDelay * (attempt + 1), ct);
        }

        return new TriggerInvocationResult(false, null, null, "Exhausted retries");
    }
}
