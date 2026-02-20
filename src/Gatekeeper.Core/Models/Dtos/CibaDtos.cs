using System.Text.Json.Serialization;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Inbound CIBA authentication request from the client (BC-Authorize endpoint).
/// Parameters align with the CIBA Core specification section 7.1.
/// </summary>
public sealed record CibaAuthenticationRequest
{
    /// <summary>Space-delimited list of requested scopes. Must include "openid".</summary>
    public required string Scope { get; init; }

    /// <summary>
    /// Bearer token provided by the client to receive asynchronous notifications
    /// (required for ping and push notification modes).
    /// </summary>
    public string? ClientNotificationToken { get; init; }

    /// <summary>
    /// Space-delimited Authentication Context Class References requested by the client.
    /// </summary>
    public string? AcrValues { get; init; }

    /// <summary>
    /// A signed JWT that identifies the end-user to be authenticated
    /// (CIBA Core §7.1 login_hint_token).
    /// </summary>
    public string? LoginHintToken { get; init; }

    /// <summary>
    /// Previously issued ID token to identify the end-user (CIBA Core §7.1 id_token_hint).
    /// </summary>
    public string? IdTokenHint { get; init; }

    /// <summary>
    /// A string identifying the end-user (e.g. username, email, phone number).
    /// At least one of login_hint_token, id_token_hint, or login_hint is required.
    /// </summary>
    public string? LoginHint { get; init; }

    /// <summary>
    /// Human-readable identifier correlating this request on the consumption
    /// and authentication devices (max 128 characters).
    /// </summary>
    public string? BindingMessage { get; init; }

    /// <summary>
    /// Secret known to the user used to bind a specific device to the request
    /// (e.g. a code entered on an ATM or kiosk).
    /// </summary>
    public string? UserCode { get; init; }

    /// <summary>
    /// Requested expiry duration in seconds for the <c>auth_req_id</c>.
    /// The server may honor a shorter or longer value.
    /// </summary>
    public int? RequestedExpiry { get; init; }
}

/// <summary>
/// Response returned by the BC-Authorize endpoint on successful CIBA request initiation.
/// </summary>
public sealed record CibaAuthenticationResponse
{
    /// <summary>
    /// Unique opaque identifier for this backchannel authentication request.
    /// The client uses this to poll or receive token delivery.
    /// </summary>
    public required string AuthReqId { get; init; }

    /// <summary>Lifetime of the <c>auth_req_id</c> in seconds.</summary>
    public required int ExpiresIn { get; init; }

    /// <summary>
    /// Minimum polling interval in seconds (poll mode only).
    /// Clients must wait at least this long between polling attempts.
    /// Null for ping and push modes.
    /// </summary>
    public int? Interval { get; init; }
}

/// <summary>
/// Error response returned from the token endpoint when a CIBA token request fails.
/// Conforms to RFC 6749 §5.2 and CIBA Core error codes.
/// </summary>
public sealed record CibaTokenErrorResponse
{
    /// <summary>
    /// Machine-readable error code (e.g. "authorization_pending", "slow_down",
    /// "access_denied", "expired_token").
    /// </summary>
    public required string Error { get; init; }

    /// <summary>Human-readable description of the error for debugging purposes.</summary>
    public string? ErrorDescription { get; init; }
}
