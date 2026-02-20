namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a remembered device that can bypass MFA challenges.
/// </summary>
public sealed class MfaRememberDevice
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the user.</summary>
    public Guid UserId { get; set; }

    /// <summary>Fingerprint identifying the device.</summary>
    public string DeviceFingerprint { get; set; } = string.Empty;

    /// <summary>User-Agent header from the device.</summary>
    public string? UserAgent { get; set; }

    /// <summary>IP address the device was remembered from.</summary>
    public string? IpAddress { get; set; }

    /// <summary>Expiration timestamp for the remembered device.</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Timestamp when the device was remembered.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to user.</summary>
    public User User { get; set; } = null!;
}
