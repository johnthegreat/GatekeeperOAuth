namespace Gatekeeper.Core.Constants;

/// <summary>
/// SAML 2.0 binding types used for protocol message transport.
/// </summary>
public enum SamlBinding
{
    /// <summary>HTTP POST binding — message is encoded in an HTML form field.</summary>
    HttpPost,

    /// <summary>HTTP Redirect binding — message is URL-encoded and sent as a query parameter.</summary>
    HttpRedirect,

    /// <summary>HTTP Artifact binding — a short artifact is passed; the full message is retrieved via back-channel.</summary>
    Artifact
}
