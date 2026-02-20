namespace Gatekeeper.Core.Models;

/// <summary>
/// Tracks login attempts for anomaly detection and account takeover prevention.
/// </summary>
public sealed class LoginAttempt
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant context.</summary>
    public Guid TenantId { get; set; }

    /// <summary>User attempting to login.</summary>
    public Guid UserId { get; set; }

    /// <summary>IP address of the login attempt.</summary>
    public string? IpAddress { get; set; }

    /// <summary>User agent string.</summary>
    public string? UserAgent { get; set; }

    /// <summary>Device fingerprint.</summary>
    public string? DeviceFingerprint { get; set; }

    /// <summary>Approximate geolocation (country/city) if available.</summary>
    public string? Location { get; set; }

    /// <summary>Latitude coordinate for impossible travel detection.</summary>
    public double? Latitude { get; set; }

    /// <summary>Longitude coordinate for impossible travel detection.</summary>
    public double? Longitude { get; set; }

    /// <summary>Whether this login was successful.</summary>
    public bool Success { get; set; }

    /// <summary>Whether this login was flagged as suspicious.</summary>
    public bool Suspicious { get; set; }

    /// <summary>Reason for suspicion (if any).</summary>
    public string? SuspicionReason { get; set; }

    /// <summary>Timestamp of the login attempt.</summary>
    public DateTimeOffset Timestamp { get; set; }

    /// <summary>Navigation to user.</summary>
    public User User { get; set; } = null!;

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;
}
