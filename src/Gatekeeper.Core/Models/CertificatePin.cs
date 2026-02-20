namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a certificate pin that constrains which certificates are accepted
/// for a specific client or tenant. Supports both thumbprint and public-key (sha256) pinning.
/// </summary>
public sealed class CertificatePin
{
    /// <summary>
    /// Primary key.
    /// </summary>
    public Guid Id { get; set; }

    /// <summary>
    /// The tenant this pin belongs to.
    /// </summary>
    public Guid TenantId { get; set; }

    /// <summary>
    /// Optional OAuth client this pin is scoped to.
    /// When null the pin applies tenant-wide.
    /// </summary>
    public Guid? ClientId { get; set; }

    /// <summary>
    /// Optional subject DN filter. When set, the pin only matches certificates
    /// whose subject DN equals this value (case-insensitive).
    /// </summary>
    public string? SubjectDn { get; set; }

    /// <summary>
    /// The pin value — either the hex SHA-1 thumbprint or the base64-encoded
    /// SHA-256 hash of the SubjectPublicKeyInfo, depending on <see cref="PinType"/>.
    /// </summary>
    public string Thumbprint { get; set; } = string.Empty;

    /// <summary>
    /// The pinning algorithm. Accepted values: <c>"sha256"</c> (HPKP-style public-key pin)
    /// or <c>"thumbprint"</c> (SHA-1 certificate thumbprint).
    /// </summary>
    public string PinType { get; set; } = "sha256";

    /// <summary>
    /// Indicates whether this pin is currently enforced.
    /// </summary>
    public bool IsActive { get; set; }

    /// <summary>
    /// The UTC timestamp when this pin was created.
    /// </summary>
    public DateTimeOffset CreatedAt { get; set; }
}
