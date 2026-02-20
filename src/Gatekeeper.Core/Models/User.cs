using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a user in the system.
/// </summary>
public sealed class User
{
    /// <summary>
    /// Unique identifier for the user.
    /// </summary>
    public Guid Id { get; set; }

    /// <summary>
    /// Tenant identifier this user belongs to.
    /// </summary>
    public Guid TenantId { get; set; }

    /// <summary>
    /// Username for authentication.
    /// </summary>
    public string Username { get; set; } = string.Empty;

    /// <summary>
    /// Email address.
    /// </summary>
    public string Email { get; set; } = string.Empty;

    /// <summary>
    /// Whether the email address has been verified.
    /// </summary>
    public bool EmailVerified { get; set; }

    /// <summary>
    /// Display name of the user.
    /// </summary>
    public string? DisplayName { get; set; }

    /// <summary>
    /// Current status of the user account.
    /// </summary>
    public UserStatus Status { get; set; }

    /// <summary>
    /// Whether the user account is active.
    /// </summary>
    public bool IsActive { get; set; }

    /// <summary>
    /// Timestamp of last successful login.
    /// </summary>
    public DateTimeOffset? LastLoginAt { get; set; }

    /// <summary>
    /// Number of consecutive failed login attempts.
    /// </summary>
    public int FailedLoginCount { get; set; }

    /// <summary>
    /// Timestamp until which the account is locked.
    /// </summary>
    public DateTimeOffset? LockedUntil { get; set; }

    /// <summary>
    /// JSON blob containing user metadata.
    /// </summary>
    public string? Metadata { get; set; }

    /// <summary>
    /// Timestamp when the user was created.
    /// </summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>
    /// Timestamp when the user was last updated.
    /// </summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>
    /// Navigation property to the tenant.
    /// </summary>
    public Tenant Tenant { get; set; } = null!;

    /// <summary>
    /// Collection of credentials associated with this user.
    /// </summary>
    public List<UserCredential> Credentials { get; set; } = [];

    /// <summary>
    /// Collection of external identity provider linkages.
    /// </summary>
    public List<UserExternalId> ExternalIds { get; set; } = [];

    /// <summary>
    /// Collection of active sessions.
    /// </summary>
    public List<Session> Sessions { get; set; } = [];

    /// <summary>
    /// Collection of client consents.
    /// </summary>
    public List<Consent> Consents { get; set; } = [];

    /// <summary>
    /// Roles assigned to this user.
    /// </summary>
    public List<UserRole> Roles { get; set; } = [];

    /// <summary>
    /// Password history for reuse prevention.
    /// </summary>
    public List<PasswordHistory> PasswordHistories { get; set; } = [];

    /// <summary>
    /// Remembered MFA devices for this user.
    /// </summary>
    public List<MfaRememberDevice> MfaRememberDevices { get; set; } = [];

    /// <summary>
    /// Terms of service acceptances.
    /// </summary>
    public List<UserTermsAcceptance> TermsAcceptances { get; set; } = [];

    /// <summary>
    /// Registered WebAuthn/FIDO2 credentials (passkeys, security keys).
    /// </summary>
    public List<WebAuthnCredential> WebAuthnCredentials { get; set; } = [];
}
