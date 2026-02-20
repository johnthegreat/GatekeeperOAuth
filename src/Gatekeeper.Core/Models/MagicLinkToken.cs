namespace Gatekeeper.Core.Models;

/// <summary>
/// Magic link token for passwordless email authentication.
/// The token hash (SHA-256) is stored; the plaintext token is returned to the client once.
/// Single-use: once consumed, the token cannot be reused.
/// </summary>
public sealed class MagicLinkToken
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant context.</summary>
    public Guid TenantId { get; set; }

    /// <summary>FK to the user who requested the magic link.</summary>
    public Guid UserId { get; set; }

    /// <summary>SHA-256 hash of the plaintext token.</summary>
    public string TokenHash { get; set; } = string.Empty;

    /// <summary>Email address associated with this magic link.</summary>
    public string Email { get; set; } = string.Empty;

    /// <summary>Timestamp when the token was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when the token expires (15-minute TTL).</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Timestamp when the token was consumed (null if unused).</summary>
    public DateTimeOffset? ConsumedAt { get; set; }

    /// <summary>Whether the token has been consumed.</summary>
    public bool IsConsumed => ConsumedAt.HasValue;

    /// <summary>Navigation to user.</summary>
    public User User { get; set; } = null!;
}
