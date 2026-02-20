using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for managing fine-grained permissions and their assignment to roles.
/// </summary>
public interface IPermissionService
{
    /// <summary>Creates a new permission.</summary>
    Task<Permission> CreateAsync(Permission permission, CancellationToken ct);

    /// <summary>Gets a permission by its unique identifier.</summary>
    Task<Permission?> GetByIdAsync(Guid id, CancellationToken ct);

    /// <summary>Gets a permission by name within a tenant.</summary>
    Task<Permission?> GetByNameAsync(Guid tenantId, string name, CancellationToken ct);

    /// <summary>Lists all permissions for a tenant with pagination.</summary>
    Task<IReadOnlyList<Permission>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct);

    /// <summary>Deletes a permission by its identifier.</summary>
    Task DeleteAsync(Guid id, CancellationToken ct);

    /// <summary>
    /// Batch assigns permissions to a role. Any permission names that are already
    /// assigned are silently skipped.
    /// </summary>
    /// <param name="roleId">The role to assign permissions to.</param>
    /// <param name="permissionNames">Permission names to assign.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The list of newly assigned role permissions.</returns>
    Task<IReadOnlyList<RolePermission>> BatchAssignToRoleAsync(Guid roleId, IReadOnlyList<string> permissionNames, CancellationToken ct);
}
