using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for managing roles and their permissions.
/// </summary>
public interface IRoleService
{
    /// <summary>Finds a role by its unique identifier.</summary>
    Task<Role?> FindByIdAsync(Guid id, CancellationToken ct);

    /// <summary>Finds a role by name within a tenant.</summary>
    Task<Role?> FindByNameAsync(Guid tenantId, string name, CancellationToken ct);

    /// <summary>Lists roles for a tenant with pagination.</summary>
    Task<IReadOnlyList<Role>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct);

    /// <summary>Creates a new role.</summary>
    Task<Role> CreateAsync(Role role, CancellationToken ct);

    /// <summary>Updates an existing role.</summary>
    Task<Role> UpdateAsync(Role role, CancellationToken ct);

    /// <summary>Deletes a role by its identifier.</summary>
    Task DeleteAsync(Guid id, CancellationToken ct);

    /// <summary>Adds a permission to a role.</summary>
    Task<RolePermission> AddPermissionAsync(Guid roleId, string permission, CancellationToken ct);

    /// <summary>Removes a permission from a role.</summary>
    Task RemovePermissionAsync(Guid roleId, Guid permissionId, CancellationToken ct);

    /// <summary>Lists permissions for a role.</summary>
    Task<IReadOnlyList<RolePermission>> ListPermissionsAsync(Guid roleId, CancellationToken ct);

    /// <summary>Assigns a role to a user.</summary>
    Task<UserRole> AssignToUserAsync(Guid userId, Guid roleId, CancellationToken ct);

    /// <summary>Removes a role from a user.</summary>
    Task RemoveFromUserAsync(Guid userId, Guid roleId, CancellationToken ct);

    /// <summary>Lists roles assigned to a user.</summary>
    Task<IReadOnlyList<UserRole>> ListUserRolesAsync(Guid userId, CancellationToken ct);

    /// <summary>Assigns a role to a group.</summary>
    Task<GroupRole> AssignToGroupAsync(Guid groupId, Guid roleId, CancellationToken ct);

    /// <summary>Removes a role from a group.</summary>
    Task RemoveFromGroupAsync(Guid groupId, Guid roleId, CancellationToken ct);

    /// <summary>Lists roles assigned to a group.</summary>
    Task<IReadOnlyList<GroupRole>> ListGroupRolesAsync(Guid groupId, CancellationToken ct);

    /// <summary>Gets all effective permissions for a user (direct + group-inherited).</summary>
    Task<IReadOnlyList<string>> GetEffectivePermissionsAsync(Guid userId, CancellationToken ct);
}
