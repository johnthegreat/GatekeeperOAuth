namespace Gatekeeper.Core.Constants;

/// <summary>
/// The client notification delivery mode for a CIBA (Client-Initiated Backchannel
/// Authentication) request, as defined in the CIBA Core specification.
/// </summary>
public enum CibaNotificationMode
{
    /// <summary>
    /// The client polls the token endpoint periodically until the authentication
    /// request is approved, denied, or expires. No server-initiated push occurs.
    /// </summary>
    Poll,

    /// <summary>
    /// The authorization server sends a ping notification to the client's
    /// notification endpoint when the authentication request is resolved.
    /// The client then fetches tokens from the token endpoint.
    /// </summary>
    Ping,

    /// <summary>
    /// The authorization server pushes the tokens directly to the client's
    /// notification endpoint once the authentication request is approved.
    /// </summary>
    Push
}
