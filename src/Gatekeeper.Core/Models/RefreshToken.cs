namespace Gatekeeper.Core.Models;

/// <summary>
/// Stored refresh token (hashed). Supports rotation and reuse detection via family chains.
/// </summary>
public sealed class RefreshToken
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant context.</summary>
    public Guid TenantId { get; set; }

    /// <summary>SHA-256 hash of the refresh token.</summary>
    public string TokenHash { get; set; } = string.Empty;

    /// <summary>FK to the client.</summary>
    public Guid ClientId { get; set; }

    /// <summary>FK to the user.</summary>
    public Guid UserId { get; set; }

    /// <summary>Space-separated granted scopes.</summary>
    public string Scopes { get; set; } = string.Empty;

    /// <summary>Family ID for reuse detection. All tokens in a chain share this.</summary>
    public string FamilyId { get; set; } = string.Empty;

    /// <summary>Hash of the token this one replaced (for chain tracking).</summary>
    public string? PreviousTokenHash { get; set; }

    /// <summary>When this token expires.</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>When this token was revoked (null = active).</summary>
    public DateTimeOffset? RevokedAt { get; set; }

    /// <summary>Hash of the token that replaced this one.</summary>
    public string? ReplacedByTokenHash { get; set; }

    /// <summary>Timestamp when the token was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to client.</summary>
    public Client Client { get; set; } = null!;

    /// <summary>Navigation to user.</summary>
    public User User { get; set; } = null!;
}
