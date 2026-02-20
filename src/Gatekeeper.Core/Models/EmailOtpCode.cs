namespace Gatekeeper.Core.Models;

/// <summary>
/// Email one-time password (OTP) code for passwordless authentication.
/// The code hash (SHA-256) is stored; the plaintext 6-digit code is returned to the client once.
/// Maximum 3 verification attempts before invalidation. 10-minute TTL.
/// </summary>
public sealed class EmailOtpCode
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant context.</summary>
    public Guid TenantId { get; set; }

    /// <summary>FK to the user who requested the OTP.</summary>
    public Guid UserId { get; set; }

    /// <summary>SHA-256 hash of the plaintext 6-digit code.</summary>
    public string CodeHash { get; set; } = string.Empty;

    /// <summary>Email address the OTP was sent to.</summary>
    public string Email { get; set; } = string.Empty;

    /// <summary>Number of verification attempts made (max 3).</summary>
    public int AttemptCount { get; set; }

    /// <summary>Timestamp when the OTP was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when the OTP expires (10-minute TTL).</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Timestamp when the OTP was successfully verified (null if not yet verified).</summary>
    public DateTimeOffset? VerifiedAt { get; set; }

    /// <summary>Whether the OTP has expired.</summary>
    public bool IsExpired => ExpiresAt <= DateTimeOffset.UtcNow;

    /// <summary>Whether the OTP is invalidated (max attempts reached or already verified).</summary>
    public bool IsInvalidated => AttemptCount >= 3 || VerifiedAt.HasValue;

    /// <summary>Navigation to user.</summary>
    public User User { get; set; } = null!;
}
