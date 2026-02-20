using Gatekeeper.Core.Constants;

namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration options for mutual TLS (mTLS) client certificate authentication.
/// Bound from the <c>GATEKEEPER:Mtls</c> configuration section.
/// </summary>
public sealed class MtlsOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "GATEKEEPER:Mtls";

    /// <summary>
    /// The enforcement mode for client certificate authentication.
    /// <list type="bullet">
    ///   <item><see cref="CertificateAuthMethod.None"/> — middleware is skipped entirely.</item>
    ///   <item><see cref="CertificateAuthMethod.Optional"/> — validates if a cert is present; does not reject if missing.</item>
    ///   <item><see cref="CertificateAuthMethod.Required"/> — rejects requests on <see cref="RequiredPaths"/> that lack a valid certificate.</item>
    /// </list>
    /// Default: <see cref="CertificateAuthMethod.None"/>.
    /// </summary>
    public CertificateAuthMethod EnforcementMode { get; set; } = CertificateAuthMethod.None;

    /// <summary>
    /// Path prefixes on which a valid client certificate is required when
    /// <see cref="EnforcementMode"/> is <see cref="CertificateAuthMethod.Required"/>.
    /// Matching is case-insensitive and uses <see cref="string.StartsWith(string, StringComparison)"/>.
    /// Default: empty (no paths require mTLS).
    /// </summary>
    public List<string> RequiredPaths { get; set; } = [];

    /// <summary>
    /// Whether to build and validate the full X.509 certificate chain against
    /// the tenant's trust store. When <c>false</c>, only expiry and revocation
    /// status are checked. Default: <c>true</c>.
    /// </summary>
    public bool ValidateChain { get; set; } = true;
}
