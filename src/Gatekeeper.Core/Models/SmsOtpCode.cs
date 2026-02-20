namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a one-time password sent via SMS for authentication or verification.
/// The plaintext code is never stored — only its SHA-256 hash is persisted.
/// </summary>
public sealed class SmsOtpCode
{
    /// <summary>Unique database identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this OTP belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>FK to the user this OTP was issued for.</summary>
    public Guid UserId { get; set; }

    /// <summary>
    /// The destination phone number in E.164 format (e.g., +15551234567).
    /// Used as the lookup key for verification.
    /// </summary>
    public string PhoneNumber { get; set; } = string.Empty;

    /// <summary>
    /// SHA-256 hash of the 6-digit plaintext OTP code.
    /// The plaintext is never stored.
    /// </summary>
    public string CodeHash { get; set; } = string.Empty;

    /// <summary>
    /// Number of verification attempts made against this OTP.
    /// Capped at 3; further attempts are rejected.
    /// </summary>
    public int AttemptCount { get; set; }

    /// <summary>Timestamp when this OTP record was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>
    /// Timestamp after which this OTP is no longer valid.
    /// Set to 10 minutes after creation.
    /// </summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>
    /// Timestamp when this OTP was successfully verified.
    /// Null if not yet verified.
    /// </summary>
    public DateTimeOffset? VerifiedAt { get; set; }

    /// <summary>Navigation property to the owning user.</summary>
    public User User { get; set; } = null!;
}
