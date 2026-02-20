namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a linkage between a user and an external identity provider.
/// </summary>
public sealed class UserExternalId
{
    /// <summary>
    /// Unique identifier for the external identity linkage.
    /// </summary>
    public Guid Id { get; set; }

    /// <summary>
    /// User identifier this linkage belongs to.
    /// </summary>
    public Guid UserId { get; set; }

    /// <summary>
    /// Identity provider identifier.
    /// </summary>
    public Guid IdentityProviderId { get; set; }

    /// <summary>
    /// Subject identifier from the external provider.
    /// </summary>
    public string ExternalSubject { get; set; } = string.Empty;

    /// <summary>
    /// Email address from the external provider.
    /// </summary>
    public string? ExternalEmail { get; set; }

    /// <summary>
    /// Display name from the external provider.
    /// </summary>
    public string? ExternalDisplayName { get; set; }

    /// <summary>
    /// Timestamp when the account was linked.
    /// </summary>
    public DateTimeOffset LinkedAt { get; set; }

    /// <summary>
    /// Timestamp when this external identity was last used for authentication.
    /// </summary>
    public DateTimeOffset? LastUsedAt { get; set; }

    /// <summary>
    /// Navigation property to the user.
    /// </summary>
    public User User { get; set; } = null!;

    /// <summary>
    /// Navigation property to the identity provider.
    /// </summary>
    public IdentityProvider IdentityProvider { get; set; } = null!;
}
