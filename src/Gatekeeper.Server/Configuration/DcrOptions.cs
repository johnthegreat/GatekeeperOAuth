namespace Gatekeeper.Server.Configuration;

/// <summary>
/// Configuration options for Dynamic Client Registration per RFC 7591 / RFC 7592.
/// Bound from the "GATEKEEPER:Dcr" configuration section.
/// </summary>
public sealed class DcrOptions
{
    /// <summary>Configuration section name for binding.</summary>
    public const string SectionName = "GATEKEEPER:Dcr";

    /// <summary>
    /// Whether dynamic client registration is enabled.
    /// Default: <c>false</c>.
    /// </summary>
    public bool Enabled { get; set; } = false;

    /// <summary>
    /// Whether open registration is allowed (no initial access token required).
    /// When <c>false</c>, clients must present a valid initial access token.
    /// Default: <c>false</c>.
    /// </summary>
    public bool AllowOpenRegistration { get; set; } = false;

    /// <summary>
    /// Whether a software_statement JWT is required in registration requests.
    /// Default: <c>false</c>.
    /// </summary>
    public bool RequireSoftwareStatement { get; set; } = false;

    /// <summary>
    /// List of trusted issuer identifiers whose software_statement JWTs are accepted.
    /// Only statements signed by these issuers will be validated.
    /// </summary>
    public string[] TrustedSoftwareStatementIssuers { get; set; } = [];

    /// <summary>
    /// JWKS URIs or inline JWKs for each trusted software statement issuer.
    /// Keys are issuer identifiers; values are JWKS URIs used to fetch verification keys.
    /// </summary>
    public Dictionary<string, string> TrustedIssuerJwksUris { get; set; } = new();

    /// <summary>
    /// Default token endpoint authentication method for newly registered clients.
    /// Default: "client_secret_basic".
    /// </summary>
    public string DefaultTokenEndpointAuthMethod { get; set; } = "client_secret_basic";

    /// <summary>
    /// Allowed grant types that can be requested during registration.
    /// Registrations requesting grant types not in this list will be rejected.
    /// Default: common grant types.
    /// </summary>
    public string[] AllowedGrantTypes { get; set; } =
    [
        "authorization_code",
        "client_credentials",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code"
    ];

    /// <summary>
    /// Allowed token endpoint authentication methods that can be requested during registration.
    /// Default: all standard methods.
    /// </summary>
    public string[] AllowedTokenEndpointAuthMethods { get; set; } =
    [
        "none",
        "client_secret_basic",
        "client_secret_post",
        "private_key_jwt"
    ];

    /// <summary>
    /// Default lifetime in seconds for client secrets issued during registration.
    /// 0 means non-expiring.
    /// Default: 0.
    /// </summary>
    public int DefaultClientSecretLifetimeSeconds { get; set; } = 0;

    /// <summary>
    /// Whether to issue a registration_access_token for RFC 7592 management.
    /// Default: <c>true</c>.
    /// </summary>
    public bool IssueRegistrationAccessToken { get; set; } = true;
}
