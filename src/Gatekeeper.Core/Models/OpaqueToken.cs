namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents an opaque (reference) access token.
/// Unlike JWTs, opaque tokens are random strings that require server-side lookup via introspection.
/// Provides better revocation control at the cost of increased latency.
/// </summary>
public sealed class OpaqueToken
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this token belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>SHA-256 hash of the opaque token string.</summary>
    public string TokenHash { get; set; } = string.Empty;

    /// <summary>Client this token was issued to.</summary>
    public Guid ClientId { get; set; }

    /// <summary>User this token represents (null for client_credentials).</summary>
    public Guid? UserId { get; set; }

    /// <summary>Space-separated list of scopes.</summary>
    public string Scopes { get; set; } = string.Empty;

    /// <summary>When this token expires.</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>When this token was revoked (null if still active).</summary>
    public DateTimeOffset? RevokedAt { get; set; }

    /// <summary>Timestamp when the token was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;

    /// <summary>Navigation to client.</summary>
    public Client Client { get; set; } = null!;

    /// <summary>Navigation to user (null for client_credentials).</summary>
    public User? User { get; set; }
}
