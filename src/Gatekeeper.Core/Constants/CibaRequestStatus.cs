namespace Gatekeeper.Core.Constants;

/// <summary>
/// Lifecycle status of a CIBA (Client-Initiated Backchannel Authentication) request.
/// </summary>
public enum CibaRequestStatus
{
    /// <summary>
    /// The request has been accepted and is awaiting end-user authentication
    /// on the consumption device (e.g. mobile push notification delivered).
    /// </summary>
    Pending,

    /// <summary>The end-user has successfully authenticated and approved the request.</summary>
    Approved,

    /// <summary>The end-user explicitly denied the authentication request.</summary>
    Denied,

    /// <summary>
    /// The request was not acted upon before the <c>ExpiresAt</c> deadline.
    /// </summary>
    Expired,

    /// <summary>
    /// Tokens have been issued and the auth_req_id has been consumed.
    /// Further token endpoint requests for this ID must be rejected.
    /// </summary>
    Consumed
}
