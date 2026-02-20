namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration options for software statement validation (RFC 7591 section 2.3).
/// Bound from the <c>GATEKEEPER:SoftwareStatement</c> configuration section.
/// </summary>
public sealed class SoftwareStatementOptions
{
    /// <summary>Configuration section name for binding.</summary>
    public const string SectionName = "GATEKEEPER:SoftwareStatement";

    /// <summary>
    /// Mapping of trusted issuer identifiers to their JWKS endpoint URIs.
    /// Only software statements signed by issuers in this dictionary will be accepted.
    /// Keys are issuer identifiers (JWT "iss" claim); values are JWKS URIs used to fetch verification keys.
    /// </summary>
    public Dictionary<string, string> TrustedIssuers { get; set; } = new();
}
