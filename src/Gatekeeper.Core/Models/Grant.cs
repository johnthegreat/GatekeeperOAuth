namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents an OAuth 2.0 grant managed via the FAPI 2.0 Grant Management API.
/// Tracks the lifecycle of a user's authorization grant to a specific client.
/// </summary>
public sealed class Grant
{
    /// <summary>Unique identifier for this grant.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this grant belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>The client that holds this grant.</summary>
    public Guid ClientId { get; set; }

    /// <summary>The user who authorized this grant.</summary>
    public Guid UserId { get; set; }

    /// <summary>Space-separated list of granted scopes.</summary>
    public string Scopes { get; set; } = string.Empty;

    /// <summary>JSON array of authorization_details (RFC 9396) associated with this grant.</summary>
    public string? AuthorizationDetailsJson { get; set; }

    /// <summary>Whether this grant is currently active.</summary>
    public bool IsActive { get; set; } = true;

    /// <summary>When this grant was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>When this grant was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>When this grant was revoked (null if still active).</summary>
    public DateTimeOffset? RevokedAt { get; set; }

    /// <summary>Navigation to the client.</summary>
    public Client Client { get; set; } = null!;

    /// <summary>Navigation to the user.</summary>
    public User User { get; set; } = null!;
}
