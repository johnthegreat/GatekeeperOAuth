using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// HTTP client for querying an Open Policy Agent (OPA) instance via its
/// REST API. Sends policy evaluation requests to <c>POST /v1/data/{path}</c>
/// and translates OPA decisions into <see cref="ExpressionResult"/> values.
/// Follows fail-secure semantics: any communication or parsing error produces
/// a deny result.
/// </summary>
public sealed class OpaClient : IOpaClient
{
    /// <summary>Named HTTP client used for OPA communication.</summary>
    private const string HttpClientName = "Opa";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly OpaOptions _options;
    private readonly ILogger<OpaClient> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="OpaClient"/> class.
    /// </summary>
    /// <param name="httpClientFactory">Factory for creating HTTP clients.</param>
    /// <param name="options">OPA configuration options.</param>
    /// <param name="logger">The logger instance for structured logging.</param>
    public OpaClient(
        IHttpClientFactory httpClientFactory,
        IOptions<OpaOptions> options,
        ILogger<OpaClient> logger)
    {
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<ExpressionResult> QueryAsync(
        string policyPath,
        ExpressionContext context,
        CancellationToken ct)
    {
        // Normalize the policy path: convert dots to slashes for the OPA REST API.
        string normalizedPath = policyPath.Replace('.', '/');

        string requestUri = $"{_options.Endpoint.TrimEnd('/')}/v1/data/{normalizedPath}";

        var input = new OpaInput(context);

        try
        {
            using var timeoutCts = new CancellationTokenSource(_options.Timeout);
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);

            HttpClient httpClient = _httpClientFactory.CreateClient(HttpClientName);

            _logger.LogDebug(
                "Querying OPA at {RequestUri} for policy {PolicyPath}",
                requestUri, policyPath);

            HttpResponseMessage response = await httpClient.PostAsJsonAsync(
                requestUri, input, linkedCts.Token);

            if (!response.IsSuccessStatusCode)
            {
                string? responseBody = null;
                try
                {
                    responseBody = await response.Content.ReadAsStringAsync(linkedCts.Token);
                }
                catch
                {
                    // Response body read failure is non-fatal.
                }

                _logger.LogWarning(
                    "OPA query failed with HTTP {StatusCode} for policy {PolicyPath}: {ResponseBody}",
                    (int)response.StatusCode, policyPath, responseBody ?? "(empty)");

                // Fail-secure: deny on HTTP error.
                return new ExpressionResult(
                    false,
                    null,
                    $"OPA returned HTTP {(int)response.StatusCode}");
            }

            // Parse the OPA response.
            OpaResponse? opaResponse = await response.Content.ReadFromJsonAsync<OpaResponse>(
                cancellationToken: linkedCts.Token);

            if (opaResponse is null)
            {
                _logger.LogWarning(
                    "OPA returned null response body for policy {PolicyPath}",
                    policyPath);

                return new ExpressionResult(false, null, "OPA returned empty response");
            }

            _logger.LogDebug(
                "OPA query succeeded for policy {PolicyPath}, result: {Result}",
                policyPath, opaResponse.Result);

            return new ExpressionResult(true, opaResponse.Result, null);
        }
        catch (HttpRequestException ex)
        {
            _logger.LogError(
                ex,
                "OPA HTTP request error for policy {PolicyPath} at {RequestUri}",
                policyPath, requestUri);

            // Fail-secure: deny on connection error.
            return new ExpressionResult(false, null, $"OPA connection error: {ex.Message}");
        }
        catch (TaskCanceledException ex) when (!ct.IsCancellationRequested)
        {
            _logger.LogError(
                ex,
                "OPA query timed out for policy {PolicyPath} at {RequestUri} (timeout: {Timeout})",
                policyPath, requestUri, _options.Timeout);

            // Fail-secure: deny on timeout.
            return new ExpressionResult(false, null, "OPA query timed out");
        }
        catch (JsonException ex)
        {
            _logger.LogError(
                ex,
                "OPA response parsing error for policy {PolicyPath}",
                policyPath);

            // Fail-secure: deny on parsing error.
            return new ExpressionResult(false, null, $"OPA response parse error: {ex.Message}");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(
                ex,
                "Unexpected error querying OPA for policy {PolicyPath} at {RequestUri}",
                policyPath, requestUri);

            // Fail-secure: deny on any unexpected error.
            return new ExpressionResult(false, null, $"Unexpected OPA error: {ex.Message}");
        }
    }

    /// <inheritdoc />
    public async Task<bool> IsAvailableAsync(CancellationToken ct)
    {
        string healthUri = $"{_options.Endpoint.TrimEnd('/')}/health";

        try
        {
            using var timeoutCts = new CancellationTokenSource(_options.Timeout);
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);

            HttpClient httpClient = _httpClientFactory.CreateClient(HttpClientName);

            HttpResponseMessage response = await httpClient.GetAsync(healthUri, linkedCts.Token);

            bool isHealthy = response.IsSuccessStatusCode;

            _logger.LogDebug(
                "OPA health check at {HealthUri}: {Status}",
                healthUri, isHealthy ? "healthy" : $"unhealthy (HTTP {(int)response.StatusCode})");

            return isHealthy;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(
                ex,
                "OPA health check failed at {HealthUri}",
                healthUri);

            return false;
        }
    }

    /// <summary>
    /// Wrapper for the OPA input document. OPA expects a JSON body with an
    /// <c>input</c> top-level key containing the evaluation context.
    /// </summary>
    private sealed record OpaInput(
        [property: JsonPropertyName("input")]
        ExpressionContext Input
    );

    /// <summary>
    /// Represents the OPA REST API response containing the evaluation result
    /// under the <c>result</c> key.
    /// </summary>
    private sealed record OpaResponse
    {
        /// <summary>The policy evaluation result from OPA.</summary>
        [JsonPropertyName("result")]
        public object? Result { get; init; }
    }

}
