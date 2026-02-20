namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a fine-grained permission that can be assigned to roles.
/// Permissions are defined as resource + action pairs (e.g., "users" + "read").
/// </summary>
public sealed class Permission
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this permission belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>
    /// Permission name (e.g., "users:read", "clients:write").
    /// Must be unique within a tenant.
    /// </summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Optional human-readable description.</summary>
    public string? Description { get; set; }

    /// <summary>The resource this permission applies to (e.g., "users", "clients").</summary>
    public string Resource { get; set; } = string.Empty;

    /// <summary>The action this permission grants (e.g., "read", "write", "delete").</summary>
    public string Action { get; set; } = string.Empty;

    /// <summary>Timestamp when the permission was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }
}
