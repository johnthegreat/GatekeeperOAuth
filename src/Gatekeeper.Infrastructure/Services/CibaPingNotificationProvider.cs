using System.Net.Http.Headers;
using System.Net.Http.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// CIBA notification provider for ping mode. When a CIBA request is resolved
/// (approved or denied), this provider sends a minimal HTTP POST to the client's
/// registered notification endpoint containing only the <c>auth_req_id</c>.
/// The client then fetches the actual tokens from the token endpoint.
/// </summary>
/// <remarks>
/// Per the CIBA Core specification section 10.2, the ping notification payload
/// contains the <c>auth_req_id</c> so the client knows which request was resolved.
/// The notification is authenticated using the <c>client_notification_token</c>
/// as a Bearer token in the Authorization header.
/// </remarks>
public sealed class CibaPingNotificationProvider : ICibaNotificationProvider
{
    /// <summary>Named HTTP client used for outbound CIBA ping notifications.</summary>
    private const string HttpClientName = "CibaPing";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IClientService _clientService;
    private readonly ILogger<CibaPingNotificationProvider> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="CibaPingNotificationProvider"/> class.
    /// </summary>
    /// <param name="httpClientFactory">Factory for creating HTTP clients.</param>
    /// <param name="clientService">Service for looking up client metadata.</param>
    /// <param name="logger">The logger instance for structured logging.</param>
    public CibaPingNotificationProvider(
        IHttpClientFactory httpClientFactory,
        IClientService clientService,
        ILogger<CibaPingNotificationProvider> logger)
    {
        _httpClientFactory = httpClientFactory;
        _clientService = clientService;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task NotifyApprovedAsync(CibaAuthRequest request, CancellationToken ct)
    {
        _logger.LogInformation(
            "CIBA ping mode: sending approval notification for client {ClientId}",
            request.ClientId);

        var payload = new CibaPingPayload(request.AuthReqId);
        await SendNotificationAsync(request, payload, ct);
    }

    /// <inheritdoc />
    public async Task NotifyDeniedAsync(CibaAuthRequest request, CancellationToken ct)
    {
        _logger.LogInformation(
            "CIBA ping mode: sending denial notification for client {ClientId}",
            request.ClientId);

        var payload = new CibaPingPayload(request.AuthReqId);
        await SendNotificationAsync(request, payload, ct);
    }

    /// <summary>
    /// Sends the ping notification payload to the client's notification endpoint.
    /// </summary>
    private async Task SendNotificationAsync(
        CibaAuthRequest request,
        CibaPingPayload payload,
        CancellationToken ct)
    {
        string? notificationEndpoint = await ResolveNotificationEndpointAsync(request, ct);

        if (string.IsNullOrWhiteSpace(notificationEndpoint))
        {
            _logger.LogWarning(
                "CIBA ping mode: no notification endpoint configured for client {ClientId}, skipping notification",
                request.ClientId);
            return;
        }

        if (string.IsNullOrWhiteSpace(request.ClientNotificationToken))
        {
            _logger.LogWarning(
                "CIBA ping mode: no client_notification_token available for client {ClientId}, skipping notification",
                request.ClientId);
            return;
        }

        try
        {
            HttpClient httpClient = _httpClientFactory.CreateClient(HttpClientName);
            httpClient.DefaultRequestHeaders.Authorization =
                new AuthenticationHeaderValue("Bearer", request.ClientNotificationToken);

            HttpResponseMessage response = await httpClient.PostAsJsonAsync(
                notificationEndpoint, payload, ct);

            if (response.IsSuccessStatusCode)
            {
                _logger.LogInformation(
                    "CIBA ping notification delivered successfully to client {ClientId} at {Endpoint}, status {StatusCode}",
                    request.ClientId, notificationEndpoint, (int)response.StatusCode);
            }
            else
            {
                _logger.LogWarning(
                    "CIBA ping notification delivery failed for client {ClientId} at {Endpoint}: HTTP {StatusCode}",
                    request.ClientId, notificationEndpoint, (int)response.StatusCode);
            }
        }
        catch (HttpRequestException ex)
        {
            _logger.LogError(
                ex,
                "CIBA ping notification HTTP error for client {ClientId} at {Endpoint}",
                request.ClientId, notificationEndpoint);
        }
        catch (TaskCanceledException ex) when (!ct.IsCancellationRequested)
        {
            _logger.LogError(
                ex,
                "CIBA ping notification timed out for client {ClientId} at {Endpoint}",
                request.ClientId, notificationEndpoint);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(
                ex,
                "CIBA ping notification unexpected error for client {ClientId} at {Endpoint}",
                request.ClientId, notificationEndpoint);
        }
    }

    /// <summary>
    /// Resolves the backchannel client notification endpoint for the given CIBA request.
    /// </summary>
    /// <remarks>
    /// TODO:HOOK:CIBA_NOTIFICATION_ENDPOINT — The Client model should have a dedicated
    /// <c>BackchannelClientNotificationEndpoint</c> property per the CIBA Core specification.
    /// Currently falls back to the client's <c>ClientUri</c> with a <c>/ciba/callback</c> suffix.
    /// </remarks>
    private async Task<string?> ResolveNotificationEndpointAsync(
        CibaAuthRequest request, CancellationToken ct)
    {
        Client? client = await _clientService.FindByIdAsync(request.ClientId, ct);

        if (client is null)
        {
            _logger.LogWarning(
                "CIBA notification: client {ClientId} not found in database",
                request.ClientId);
            return null;
        }

        // TODO:HOOK:CIBA_NOTIFICATION_ENDPOINT — Replace with client.BackchannelClientNotificationEndpoint
        // once the field is added to the Client model. Per CIBA Core spec section 4,
        // the backchannel_client_notification_endpoint is registered client metadata.
        if (!string.IsNullOrWhiteSpace(client.ClientUri))
        {
            string baseUri = client.ClientUri.TrimEnd('/');
            return $"{baseUri}/ciba/callback";
        }

        return null;
    }

    /// <summary>
    /// Payload for a CIBA ping notification. Contains only the <c>auth_req_id</c>
    /// per the CIBA Core specification section 10.2.
    /// </summary>
    private sealed record CibaPingPayload(
        [property: System.Text.Json.Serialization.JsonPropertyName("auth_req_id")]
        string AuthReqId
    );
}
