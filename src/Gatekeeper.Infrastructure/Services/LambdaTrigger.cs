using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;
using System.Text;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// AWS Lambda trigger that invokes Lambda functions via their HTTP endpoint
/// (Function URL or API Gateway). Uses the same HTTP invocation pattern
/// as <see cref="WebhookTrigger"/> but includes Lambda-specific headers.
/// </summary>
public sealed class LambdaTrigger : IServerlessTrigger
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<LambdaTrigger> _logger;

    private const int MaxRetries = 3;
    private static readonly TimeSpan RetryDelay = TimeSpan.FromSeconds(2);

    /// <inheritdoc />
    public string TriggerType => "Lambda";

    /// <summary>
    /// Initializes a new instance of <see cref="LambdaTrigger"/>.
    /// </summary>
    public LambdaTrigger(
        IHttpClientFactory httpClientFactory,
        ILogger<LambdaTrigger> logger)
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

                // Lambda-specific: indicate async invocation type.
                request.Headers.TryAddWithoutValidation("X-Amz-Invocation-Type", "RequestResponse");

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
                        "Lambda trigger to {Url} succeeded with status {StatusCode}",
                        endpointUrl, (int)response.StatusCode);

                    return new TriggerInvocationResult(
                        Success: true,
                        StatusCode: (int)response.StatusCode,
                        ResponseBody: body,
                        ErrorMessage: null);
                }

                _logger.LogWarning(
                    "Lambda trigger to {Url} returned {StatusCode} on attempt {Attempt}",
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
                    "Lambda trigger to {Url} failed on attempt {Attempt}, retrying",
                    endpointUrl, attempt + 1);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Lambda trigger to {Url} failed after all retries", endpointUrl);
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
