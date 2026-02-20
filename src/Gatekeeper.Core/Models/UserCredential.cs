using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a user's authentication credential.
/// </summary>
public sealed class UserCredential
{
    /// <summary>
    /// Unique identifier for the credential.
    /// </summary>
    public Guid Id { get; set; }

    /// <summary>
    /// User identifier this credential belongs to.
    /// </summary>
    public Guid UserId { get; set; }

    /// <summary>
    /// Type of credential.
    /// </summary>
    public CredentialType CredentialType { get; set; }

    /// <summary>
    /// Hashed value of the credential (password hash, TOTP secret, etc.).
    /// </summary>
    public string HashedValue { get; set; } = string.Empty;

    /// <summary>
    /// Salt used for hashing (if applicable).
    /// </summary>
    public string? Salt { get; set; }

    /// <summary>
    /// Whether the credential is active and can be used.
    /// </summary>
    public bool IsActive { get; set; }

    /// <summary>
    /// Timestamp when the credential was created.
    /// </summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>
    /// Timestamp when the credential was last updated.
    /// </summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>
    /// Navigation property to the user.
    /// </summary>
    public User User { get; set; } = null!;
}
