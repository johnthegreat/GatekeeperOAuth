namespace Gatekeeper.Core.Models;

/// <summary>
/// Tracks an admin impersonation session where an administrator
/// acts as another user via a short-lived access token with
/// RFC 8693 §4.1 <c>act</c> claims.
/// </summary>
public sealed class ImpersonationSession
{
    /// <summary>Unique identifier for this impersonation session.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant context for multi-tenant isolation.</summary>
    public Guid TenantId { get; set; }

    /// <summary>The administrator performing the impersonation.</summary>
    public Guid AdminUserId { get; set; }

    /// <summary>The user being impersonated.</summary>
    public Guid TargetUserId { get; set; }

    /// <summary>The OAuth client context for the impersonation token.</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>SHA-256 hash of the issued access token (never store plaintext).</summary>
    public string AccessTokenHash { get; set; } = string.Empty;

    /// <summary>Whether this impersonation session is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>Reason the session was revoked, if applicable.</summary>
    public string? RevokedReason { get; set; }

    /// <summary>Timestamp when the impersonation session was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when the impersonation token expires (15-minute lifetime).</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Timestamp when the session was explicitly revoked.</summary>
    public DateTimeOffset? RevokedAt { get; set; }

    /// <summary>Timestamp when the session naturally ended (token expired).</summary>
    public DateTimeOffset? EndedAt { get; set; }

    /// <summary>Navigation property to the admin user performing impersonation.</summary>
    public User AdminUser { get; set; } = null!;

    /// <summary>Navigation property to the target user being impersonated.</summary>
    public User TargetUser { get; set; } = null!;
}
