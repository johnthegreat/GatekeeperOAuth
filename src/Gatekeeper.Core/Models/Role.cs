namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a role for RBAC.
/// </summary>
public sealed class Role
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this role belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Role name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Human-readable display name.</summary>
    public string? DisplayName { get; set; }

    /// <summary>Optional description.</summary>
    public string? Description { get; set; }

    /// <summary>Whether this role is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>Timestamp when the role was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when the role was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;

    /// <summary>Permissions assigned to this role.</summary>
    public List<RolePermission> Permissions { get; set; } = [];
}
