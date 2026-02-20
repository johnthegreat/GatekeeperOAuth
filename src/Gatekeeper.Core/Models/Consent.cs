namespace Gatekeeper.Core.Models;

/// <summary>
/// Records a user's consent grant to a client for specific scopes.
/// </summary>
public sealed class Consent
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant context.</summary>
    public Guid TenantId { get; set; }

    /// <summary>FK to the user who granted consent.</summary>
    public Guid UserId { get; set; }

    /// <summary>FK to the client that received consent.</summary>
    public Guid ClientId { get; set; }

    /// <summary>Space-separated list of granted scopes.</summary>
    public string GrantedScopes { get; set; } = string.Empty;

    /// <summary>When consent was revoked (null = active).</summary>
    public DateTimeOffset? RevokedAt { get; set; }

    /// <summary>Timestamp when consent was granted.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when consent was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>Navigation to user.</summary>
    public User User { get; set; } = null!;

    /// <summary>Navigation to client.</summary>
    public Client Client { get; set; } = null!;
}
