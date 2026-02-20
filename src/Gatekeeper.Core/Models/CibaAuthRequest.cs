using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a CIBA (Client-Initiated Backchannel Authentication) request
/// as defined in the OpenID Connect Client-Initiated Backchannel Authentication
/// Flow Core specification.
/// </summary>
public sealed class CibaAuthRequest
{
    /// <summary>Unique database identifier for this CIBA request record.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant context for this CIBA request.</summary>
    public Guid TenantId { get; set; }

    /// <summary>
    /// The opaque <c>auth_req_id</c> value returned to the client.
    /// This value is unique across all active requests and is used to poll
    /// or receive notifications, and subsequently exchange for tokens.
    /// </summary>
    public string AuthReqId { get; set; } = string.Empty;

    /// <summary>The OAuth 2.0 client that initiated this backchannel auth request.</summary>
    public Guid ClientId { get; set; }

    /// <summary>Space-delimited list of requested scopes.</summary>
    public string Scope { get; set; } = string.Empty;

    /// <summary>
    /// Optional human-readable identifier to help the user correlate what they
    /// are approving on the consumption device (max 128 chars per CIBA spec).
    /// </summary>
    public string? BindingMessage { get; set; }

    /// <summary>
    /// Optional user-provided code to bind the authentication request to a
    /// specific physical device (e.g. OTP entered on an ATM).
    /// </summary>
    public string? UserCode { get; set; }

    /// <summary>
    /// The resolved user identifier for whom authentication is being requested.
    /// Null until the authorization server resolves the login hint to an account.
    /// </summary>
    public Guid? UserId { get; set; }

    /// <summary>Current lifecycle status of this CIBA request.</summary>
    public CibaRequestStatus Status { get; set; }

    /// <summary>Delivery mechanism the client expects for result notification.</summary>
    public CibaNotificationMode NotificationMode { get; set; }

    /// <summary>
    /// Token provided by the client that the authorization server uses to
    /// authenticate itself when delivering ping or push notifications.
    /// </summary>
    public string? ClientNotificationToken { get; set; }

    /// <summary>Client-requested expiry duration in seconds. Null uses the server default.</summary>
    public int? RequestedExpiry { get; set; }

    /// <summary>Absolute time at which this auth_req_id expires and is no longer valid.</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>When this request record was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>When this request record was last modified (status change, approval, etc.).</summary>
    public DateTimeOffset? UpdatedAt { get; set; }
}
