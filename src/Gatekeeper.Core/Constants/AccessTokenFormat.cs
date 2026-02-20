namespace Gatekeeper.Core.Constants;

/// <summary>
/// Format of the access token issued to a client.
/// </summary>
public enum AccessTokenFormat
{
    /// <summary>JSON Web Token (RFC 7519) access token.</summary>
    Jwt,

    /// <summary>Opaque reference token resolved via introspection.</summary>
    Opaque
}
