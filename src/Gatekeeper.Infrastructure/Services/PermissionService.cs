using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// EF Core implementation of <see cref="IPermissionService"/>.
/// Manages fine-grained permissions and their assignment to roles.
/// </summary>
public sealed class PermissionService : IPermissionService
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<PermissionService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="PermissionService"/>.
    /// </summary>
    public PermissionService(GatekeeperDbContext db, ILogger<PermissionService> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<Permission> CreateAsync(Permission permission, CancellationToken ct)
    {
        permission.Id = Guid.NewGuid();
        permission.CreatedAt = DateTimeOffset.UtcNow;

        _db.Permissions.Add(permission);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created permission {PermissionId} '{PermissionName}' in tenant {TenantId}",
            permission.Id, permission.Name, permission.TenantId);

        return permission;
    }

    /// <inheritdoc />
    public async Task<Permission?> GetByIdAsync(Guid id, CancellationToken ct)
    {
        return await _db.Permissions.FindAsync(new object[] { id }, ct);
    }

    /// <inheritdoc />
    public async Task<Permission?> GetByNameAsync(Guid tenantId, string name, CancellationToken ct)
    {
        return await _db.Permissions
            .FirstOrDefaultAsync(p => p.TenantId == tenantId && p.Name == name, ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Permission>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct)
    {
        return await _db.Permissions
            .Where(p => p.TenantId == tenantId)
            .OrderBy(p => p.Name)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        Permission permission = await _db.Permissions.FindAsync(new object[] { id }, ct)
            ?? throw new InvalidOperationException($"Permission '{id}' not found.");

        _db.Permissions.Remove(permission);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted permission {PermissionId}", id);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<RolePermission>> BatchAssignToRoleAsync(
        Guid roleId, IReadOnlyList<string> permissionNames, CancellationToken ct)
    {
        // Verify the role exists.
        bool roleExists = await _db.Roles.AnyAsync(r => r.Id == roleId, ct);
        if (!roleExists)
            throw new InvalidOperationException($"Role '{roleId}' not found.");

        // Load existing permissions for this role to skip duplicates.
        HashSet<string> existingPermissions = (await _db.RolePermissions
            .Where(rp => rp.RoleId == roleId)
            .Select(rp => rp.Permission)
            .ToListAsync(ct))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        List<RolePermission> newAssignments = [];

        foreach (string permissionName in permissionNames)
        {
            if (existingPermissions.Contains(permissionName))
                continue;

            var rolePermission = new RolePermission
            {
                Id = Guid.NewGuid(),
                RoleId = roleId,
                Permission = permissionName,
                CreatedAt = DateTimeOffset.UtcNow
            };

            _db.RolePermissions.Add(rolePermission);
            newAssignments.Add(rolePermission);
        }

        if (newAssignments.Count > 0)
        {
            await _db.SaveChangesAsync(ct);
            _logger.LogInformation("Batch assigned {Count} permissions to role {RoleId}",
                newAssignments.Count, roleId);
        }

        return newAssignments;
    }
}
