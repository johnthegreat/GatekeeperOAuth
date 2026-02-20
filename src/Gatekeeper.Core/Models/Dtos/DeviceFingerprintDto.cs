namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Read-only DTO returned by device fingerprint API responses.
/// Raw header values are included for audit purposes; the fingerprint
/// hash is the authoritative identity of the device.
/// </summary>
public sealed record DeviceFingerprintDto(
    /// <summary>Unique identifier of the fingerprint record.</summary>
    Guid Id,

    /// <summary>Identifier of the session this fingerprint is bound to.</summary>
    Guid SessionId,

    /// <summary>
    /// SHA-256 hex hash of the normalised fingerprint components.
    /// Raw header values are never returned in API responses.
    /// </summary>
    string FingerprintHash,

    /// <summary>User-Agent string captured at fingerprint creation time.</summary>
    string? UserAgent,

    /// <summary>Accept-Language header captured at fingerprint creation time.</summary>
    string? AcceptLanguage,

    /// <summary>X-Device-Info hint captured at fingerprint creation time.</summary>
    string? ClientHints,

    /// <summary>Client IP address at fingerprint creation time.</summary>
    string? IpAddress,

    /// <summary>Timestamp when this fingerprint record was first created.</summary>
    DateTimeOffset CreatedAt,

    /// <summary>Timestamp of the most recent request that matched this fingerprint.</summary>
    DateTimeOffset LastSeenAt
);
