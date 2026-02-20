namespace Gatekeeper.Core.Constants;

/// <summary>
/// Type of OAuth client.
/// </summary>
public enum ClientType
{
    /// <summary>Confidential client capable of maintaining credential secrecy (e.g., server-side web app).</summary>
    Confidential,

    /// <summary>Public client unable to maintain credential secrecy (e.g., SPA, mobile app).</summary>
    Public,

    /// <summary>Service client for machine-to-machine communication.</summary>
    Service
}
