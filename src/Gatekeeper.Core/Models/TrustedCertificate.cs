namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a trusted CA or leaf certificate that is registered for a tenant.
/// Used to validate client certificates presented during mTLS authentication.
/// </summary>
public sealed class TrustedCertificate
{
    /// <summary>
    /// Primary key.
    /// </summary>
    public Guid Id { get; set; }

    /// <summary>
    /// The tenant this trusted certificate belongs to.
    /// </summary>
    public Guid TenantId { get; set; }

    /// <summary>
    /// The X.500 distinguished name of the certificate subject (e.g., "CN=example.com, O=Acme Corp").
    /// </summary>
    public string SubjectDn { get; set; } = string.Empty;

    /// <summary>
    /// The X.500 distinguished name of the certificate issuer.
    /// </summary>
    public string IssuerDn { get; set; } = string.Empty;

    /// <summary>
    /// The SHA-1 thumbprint (hex) of the certificate, used for rapid lookup and pinning.
    /// </summary>
    public string Thumbprint { get; set; } = string.Empty;

    /// <summary>
    /// The PEM-encoded certificate content (public key only — no private key).
    /// </summary>
    public string CertificatePem { get; set; } = string.Empty;

    /// <summary>
    /// Indicates whether this certificate is currently trusted. Set to false to revoke trust.
    /// </summary>
    public bool IsActive { get; set; }

    /// <summary>
    /// The UTC timestamp at which the certificate expires. Used to warn on or reject expired certificates.
    /// </summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>
    /// The UTC timestamp when this record was created.
    /// </summary>
    public DateTimeOffset CreatedAt { get; set; }
}
