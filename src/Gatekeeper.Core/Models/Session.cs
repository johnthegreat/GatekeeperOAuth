namespace Gatekeeper.Core.Models;

/// <summary>
/// User session tracking.
/// </summary>
public sealed class Session
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant context.</summary>
    public Guid TenantId { get; set; }

    /// <summary>FK to the user.</summary>
    public Guid UserId { get; set; }

    /// <summary>Opaque session token.</summary>
    public string SessionToken { get; set; } = string.Empty;

    /// <summary>Client IP address at session creation.</summary>
    public string? IpAddress { get; set; }

    /// <summary>User-Agent header at session creation.</summary>
    public string? UserAgent { get; set; }

    /// <summary>Fingerprint identifying the device for this session.</summary>
    public string? DeviceFingerprint { get; set; }

    /// <summary>Whether this is a persistent (remember me) session.</summary>
    public bool IsPersistent { get; set; }

    /// <summary>Sliding expiration window in minutes (null = absolute expiry only).</summary>
    public int? SlidingExpirationMinutes { get; set; }

    /// <summary>Whether this session is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>When this session expires.</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Last activity timestamp (updated on each request).</summary>
    public DateTimeOffset LastActivityAt { get; set; }

    /// <summary>Timestamp when the user authenticated (used for max_age and auth_time).</summary>
    public DateTimeOffset AuthenticatedAt { get; set; }

    /// <summary>Timestamp when the user last confirmed their password (for sensitive operations).</summary>
    public DateTimeOffset? PasswordConfirmedAt { get; set; }

    /// <summary>Timestamp when the session was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to user.</summary>
    public User User { get; set; } = null!;
}
