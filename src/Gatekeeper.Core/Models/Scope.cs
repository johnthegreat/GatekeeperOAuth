namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents an OAuth/OIDC scope.
/// </summary>
public sealed class Scope
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this scope belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Scope name (e.g. "openid", "profile", "api.read").</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Human-readable display name.</summary>
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>Optional description shown on consent screen.</summary>
    public string? Description { get; set; }

    /// <summary>Whether this is a standard OIDC scope (openid, profile, email, etc.).</summary>
    public bool IsStandard { get; set; }

    /// <summary>JSON array of claim names included when this scope is granted.</summary>
    public string? Claims { get; set; }

    /// <summary>Whether this scope is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>Timestamp when the scope was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when the scope was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;
}
