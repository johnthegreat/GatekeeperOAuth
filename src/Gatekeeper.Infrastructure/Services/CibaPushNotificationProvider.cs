using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Serialization;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// CIBA notification provider for push mode. When a CIBA request is approved,
/// this provider sends an HTTP POST containing the complete token response
/// (access token, token type, expiration, optional refresh token) directly to
/// the client's registered notification endpoint. When denied, it sends an
/// error payload with <c>error: "access_denied"</c>.
/// </summary>
/// <remarks>
/// Per the CIBA Core specification section 10.3, the push notification delivers
/// tokens directly so the client never needs to call the token endpoint. The
/// request is authenticated using the <c>client_notification_token</c> as a
/// Bearer token in the Authorization header.
/// </remarks>
public sealed class CibaPushNotificationProvider : ICibaNotificationProvider
{
    /// <summary>Named HTTP client used for outbound CIBA push notifications.</summary>
    private const string HttpClientName = "CibaPush";

    /// <summary>Default access token lifetime in seconds when issuing tokens for push mode.</summary>
    private const int DefaultAccessTokenLifetimeSeconds = 300;

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IClientService _clientService;
    private readonly ITokenService _tokenService;
    private readonly ILogger<CibaPushNotificationProvider> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="CibaPushNotificationProvider"/> class.
    /// </summary>
    /// <param name="httpClientFactory">Factory for creating HTTP clients.</param>
    /// <param name="clientService">Service for looking up client metadata.</param>
    /// <param name="tokenService">Service for creating access and refresh tokens.</param>
    /// <param name="logger">The logger instance for structured logging.</param>
    public CibaPushNotificationProvider(
        IHttpClientFactory httpClientFactory,
        IClientService clientService,
        ITokenService tokenService,
        ILogger<CibaPushNotificationProvider> logger)
    {
        _httpClientFactory = httpClientFactory;
        _clientService = clientService;
        _tokenService = tokenService;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task NotifyApprovedAsync(CibaAuthRequest request, CancellationToken ct)
    {
        _logger.LogInformation(
            "CIBA push mode: preparing token delivery for client {ClientId}",
            request.ClientId);

        string? notificationEndpoint = await ResolveNotificationEndpointAsync(request, ct);

        if (string.IsNullOrWhiteSpace(notificationEndpoint))
        {
            _logger.LogWarning(
                "CIBA push mode: no notification endpoint configured for client {ClientId}, cannot deliver tokens",
                request.ClientId);
            return;
        }

        if (string.IsNullOrWhiteSpace(request.ClientNotificationToken))
        {
            _logger.LogWarning(
                "CIBA push mode: no client_notification_token available for client {ClientId}, cannot deliver tokens",
                request.ClientId);
            return;
        }

        // Look up the client to determine token lifetime and OAuth client_id string.
        Client? client = await _clientService.FindByIdAsync(request.ClientId, ct);

        if (client is null)
        {
            _logger.LogWarning(
                "CIBA push mode: client {ClientId} not found, cannot issue tokens",
                request.ClientId);
            return;
        }

        // Determine the subject for the access token.
        string subject = request.UserId.HasValue
            ? request.UserId.Value.ToString()
            : client.ClientId;

        // Parse the granted scopes from the stored request.
        string[] grantedScopes = request.Scope
            .Split(' ', StringSplitOptions.RemoveEmptyEntries);

        int lifetime = client.AccessTokenLifetimeSeconds > 0
            ? client.AccessTokenLifetimeSeconds
            : DefaultAccessTokenLifetimeSeconds;

        // Issue access token.
        string accessToken = await _tokenService.CreateAccessTokenAsync(
            subject: subject,
            clientId: client.ClientId,
            scopes: grantedScopes,
            additionalClaims: null,
            lifetimeSeconds: lifetime,
            ct);

        // Issue refresh token for offline_access scope.
        string? refreshToken = null;
        if (grantedScopes.Contains("offline_access", StringComparer.Ordinal))
        {
            refreshToken = _tokenService.CreateRefreshToken();
        }

        var tokenPayload = new CibaPushTokenPayload
        {
            AuthReqId = request.AuthReqId,
            AccessToken = accessToken,
            TokenType = "Bearer",
            ExpiresIn = lifetime,
            RefreshToken = refreshToken
        };

        await SendNotificationAsync(request, notificationEndpoint, tokenPayload, ct);
    }

    /// <inheritdoc />
    public async Task NotifyDeniedAsync(CibaAuthRequest request, CancellationToken ct)
    {
        _logger.LogInformation(
            "CIBA push mode: sending denial notification for client {ClientId}",
            request.ClientId);

        string? notificationEndpoint = await ResolveNotificationEndpointAsync(request, ct);

        if (string.IsNullOrWhiteSpace(notificationEndpoint))
        {
            _logger.LogWarning(
                "CIBA push mode: no notification endpoint configured for client {ClientId}, skipping denial notification",
                request.ClientId);
            return;
        }

        if (string.IsNullOrWhiteSpace(request.ClientNotificationToken))
        {
            _logger.LogWarning(
                "CIBA push mode: no client_notification_token available for client {ClientId}, skipping denial notification",
                request.ClientId);
            return;
        }

        var errorPayload = new CibaPushErrorPayload
        {
            AuthReqId = request.AuthReqId,
            Error = "access_denied",
            ErrorDescription = "The end-user denied the authentication request."
        };

        await SendNotificationAsync(request, notificationEndpoint, errorPayload, ct);
    }

    /// <summary>
    /// Sends a notification payload to the client's notification endpoint.
    /// </summary>
    private async Task SendNotificationAsync<TPayload>(
        CibaAuthRequest request,
        string notificationEndpoint,
        TPayload payload,
        CancellationToken ct)
    {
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
                    "CIBA push notification delivered successfully to client {ClientId} at {Endpoint}, status {StatusCode}",
                    request.ClientId, notificationEndpoint, (int)response.StatusCode);
            }
            else
            {
                _logger.LogWarning(
                    "CIBA push notification delivery failed for client {ClientId} at {Endpoint}: HTTP {StatusCode}",
                    request.ClientId, notificationEndpoint, (int)response.StatusCode);
            }
        }
        catch (HttpRequestException ex)
        {
            _logger.LogError(
                ex,
                "CIBA push notification HTTP error for client {ClientId} at {Endpoint}",
                request.ClientId, notificationEndpoint);
        }
        catch (TaskCanceledException ex) when (!ct.IsCancellationRequested)
        {
            _logger.LogError(
                ex,
                "CIBA push notification timed out for client {ClientId} at {Endpoint}",
                request.ClientId, notificationEndpoint);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(
                ex,
                "CIBA push notification unexpected error for client {ClientId} at {Endpoint}",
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
    /// Token payload pushed to the client's notification endpoint upon approval.
    /// Conforms to the CIBA Core specification section 10.3.1.
    /// </summary>
    private sealed record CibaPushTokenPayload
    {
        /// <summary>The auth_req_id identifying this CIBA request.</summary>
        [JsonPropertyName("auth_req_id")]
        public required string AuthReqId { get; init; }

        /// <summary>The issued access token.</summary>
        [JsonPropertyName("access_token")]
        public required string AccessToken { get; init; }

        /// <summary>The token type (always "Bearer").</summary>
        [JsonPropertyName("token_type")]
        public required string TokenType { get; init; }

        /// <summary>Access token lifetime in seconds.</summary>
        [JsonPropertyName("expires_in")]
        public required int ExpiresIn { get; init; }

        /// <summary>Optional refresh token (present when offline_access scope was granted).</summary>
        [JsonPropertyName("refresh_token")]
        public string? RefreshToken { get; init; }
    }

    /// <summary>
    /// Error payload pushed to the client's notification endpoint upon denial.
    /// Conforms to RFC 6749 error response format.
    /// </summary>
    private sealed record CibaPushErrorPayload
    {
        /// <summary>The auth_req_id identifying this CIBA request.</summary>
        [JsonPropertyName("auth_req_id")]
        public required string AuthReqId { get; init; }

        /// <summary>Machine-readable error code.</summary>
        [JsonPropertyName("error")]
        public required string Error { get; init; }

        /// <summary>Human-readable description of the error.</summary>
        [JsonPropertyName("error_description")]
        public string? ErrorDescription { get; init; }
    }
}
