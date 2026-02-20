namespace Gatekeeper.Core.Models;

/// <summary>
/// Tracks device fingerprints associated with user sessions.
/// The fingerprint is derived from request metadata (User-Agent, Accept-Language,
/// client hints) and stored as a SHA-256 hash — raw header values are retained
/// only for informational/audit purposes.
/// </summary>
public sealed class DeviceFingerprint
{
    /// <summary>Unique database identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this fingerprint record belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>FK to the user whose session this fingerprint is bound to.</summary>
    public Guid UserId { get; set; }

    /// <summary>FK to the session this fingerprint was captured from.</summary>
    public Guid SessionId { get; set; }

    /// <summary>
    /// SHA-256 hex hash of the normalised fingerprint components
    /// (User-Agent + Accept-Language + client hints).
    /// The plaintext inputs are never stored in this column.
    /// </summary>
    public string FingerprintHash { get; set; } = string.Empty;

    /// <summary>Raw User-Agent header value captured at the time of fingerprinting.</summary>
    public string? UserAgent { get; set; }

    /// <summary>Raw Accept-Language header value captured at the time of fingerprinting.</summary>
    public string? AcceptLanguage { get; set; }

    /// <summary>
    /// Device hint metadata from the <c>X-Device-Info</c> header
    /// (e.g., screen resolution, colour depth). Null when the header is absent.
    /// </summary>
    public string? ClientHints { get; set; }

    /// <summary>Client IP address at the time the fingerprint was captured.</summary>
    public string? IpAddress { get; set; }

    /// <summary>Timestamp when this fingerprint record was first created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp of the most recent request that matched this fingerprint.</summary>
    public DateTimeOffset LastSeenAt { get; set; }

    /// <summary>Navigation property to the owning user.</summary>
    public User User { get; set; } = null!;
}
