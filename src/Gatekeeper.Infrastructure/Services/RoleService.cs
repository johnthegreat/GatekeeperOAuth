using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages roles, permissions, and role assignments.
/// </summary>
public sealed class RoleService : IRoleService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<RoleService> _logger;

    public RoleService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<RoleService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    // ── Role CRUD (Task 3.19) ──────────────────────────────────────

    /// <inheritdoc />
    public async Task<Role?> FindByIdAsync(Guid id, CancellationToken ct)
    {
        return await _db.Roles
            .Include(r => r.Permissions)
            .FirstOrDefaultAsync(r => r.Id == id, ct);
    }

    /// <inheritdoc />
    public async Task<Role?> FindByNameAsync(Guid tenantId, string name, CancellationToken ct)
    {
        return await _db.Roles
            .Include(r => r.Permissions)
            .FirstOrDefaultAsync(r => r.TenantId == tenantId && r.Name == name, ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Role>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct)
    {
        return await _db.Roles
            .Where(r => r.TenantId == tenantId)
            .OrderBy(r => r.Name)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<Role> CreateAsync(Role role, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        DateTimeOffset now = DateTimeOffset.UtcNow;

        role.Id = Guid.NewGuid();
        role.TenantId = tenantId;
        role.IsActive = true;
        role.CreatedAt = now;
        role.UpdatedAt = now;

        _db.Roles.Add(role);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.AdminActionPerformed,
            tenantId,
            ActorType.Admin,
            null,
            "Role",
            role.Id.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["action"] = "created",
                ["name"] = role.Name
            }), ct);

        _logger.LogInformation("Created role {RoleId} ({Name})", role.Id, role.Name);

        return role;
    }

    /// <inheritdoc />
    public async Task<Role> UpdateAsync(Role role, CancellationToken ct)
    {
        role.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated role {RoleId}", role.Id);

        return role;
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        Role? role = await _db.Roles.FindAsync([id], ct)
            ?? throw new InvalidOperationException("Role not found.");

        _db.Roles.Remove(role);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted role {RoleId}", id);
    }

    // ── Permission Management (Task 3.19) ──────────────────────────

    /// <inheritdoc />
    public async Task<RolePermission> AddPermissionAsync(Guid roleId, string permission, CancellationToken ct)
    {
        bool exists = await _db.RolePermissions
            .AnyAsync(rp => rp.RoleId == roleId && rp.Permission == permission, ct);

        if (exists)
            throw new InvalidOperationException("Permission already assigned to this role.");

        var rolePermission = new RolePermission
        {
            Id = Guid.NewGuid(),
            RoleId = roleId,
            Permission = permission,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.RolePermissions.Add(rolePermission);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Added permission {Permission} to role {RoleId}", permission, roleId);

        return rolePermission;
    }

    /// <inheritdoc />
    public async Task RemovePermissionAsync(Guid roleId, Guid permissionId, CancellationToken ct)
    {
        var permissions = await _db.RolePermissions
            .Where(rp => rp.RoleId == roleId && rp.Id == permissionId)
            .ToListAsync(ct);

        if (permissions.Count == 0)
            throw new InvalidOperationException("Permission not found on this role.");

        _db.RolePermissions.RemoveRange(permissions);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Removed permission {PermissionId} from role {RoleId}", permissionId, roleId);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<RolePermission>> ListPermissionsAsync(Guid roleId, CancellationToken ct)
    {
        return await _db.RolePermissions
            .Where(rp => rp.RoleId == roleId)
            .OrderBy(rp => rp.Permission)
            .ToListAsync(ct);
    }

    // ── User Role Assignments (Task 3.23) ──────────────────────────

    /// <inheritdoc />
    public async Task<UserRole> AssignToUserAsync(Guid userId, Guid roleId, CancellationToken ct)
    {
        bool exists = await _db.UserRoles
            .AnyAsync(ur => ur.UserId == userId && ur.RoleId == roleId, ct);

        if (exists)
            throw new InvalidOperationException("Role already assigned to this user.");

        var userRole = new UserRole
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            RoleId = roleId,
            AssignedAt = DateTimeOffset.UtcNow
        };

        _db.UserRoles.Add(userRole);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Assigned role {RoleId} to user {UserId}", roleId, userId);

        return userRole;
    }

    /// <inheritdoc />
    public async Task RemoveFromUserAsync(Guid userId, Guid roleId, CancellationToken ct)
    {
        var assignments = await _db.UserRoles
            .Where(ur => ur.UserId == userId && ur.RoleId == roleId)
            .ToListAsync(ct);

        if (assignments.Count == 0)
            throw new InvalidOperationException("Role not assigned to this user.");

        _db.UserRoles.RemoveRange(assignments);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Removed role {RoleId} from user {UserId}", roleId, userId);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<UserRole>> ListUserRolesAsync(Guid userId, CancellationToken ct)
    {
        return await _db.UserRoles
            .Include(ur => ur.Role)
            .Where(ur => ur.UserId == userId)
            .OrderBy(ur => ur.AssignedAt)
            .ToListAsync(ct);
    }

    // ── Group Role Assignments (Task 3.23) ─────────────────────────

    /// <inheritdoc />
    public async Task<GroupRole> AssignToGroupAsync(Guid groupId, Guid roleId, CancellationToken ct)
    {
        bool exists = await _db.GroupRoles
            .AnyAsync(gr => gr.GroupId == groupId && gr.RoleId == roleId, ct);

        if (exists)
            throw new InvalidOperationException("Role already assigned to this group.");

        var groupRole = new GroupRole
        {
            Id = Guid.NewGuid(),
            GroupId = groupId,
            RoleId = roleId,
            AssignedAt = DateTimeOffset.UtcNow
        };

        _db.GroupRoles.Add(groupRole);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Assigned role {RoleId} to group {GroupId}", roleId, groupId);

        return groupRole;
    }

    /// <inheritdoc />
    public async Task RemoveFromGroupAsync(Guid groupId, Guid roleId, CancellationToken ct)
    {
        var assignments = await _db.GroupRoles
            .Where(gr => gr.GroupId == groupId && gr.RoleId == roleId)
            .ToListAsync(ct);

        if (assignments.Count == 0)
            throw new InvalidOperationException("Role not assigned to this group.");

        _db.GroupRoles.RemoveRange(assignments);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Removed role {RoleId} from group {GroupId}", roleId, groupId);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<GroupRole>> ListGroupRolesAsync(Guid groupId, CancellationToken ct)
    {
        return await _db.GroupRoles
            .Include(gr => gr.Role)
            .Where(gr => gr.GroupId == groupId)
            .OrderBy(gr => gr.AssignedAt)
            .ToListAsync(ct);
    }

    // ── Effective Permissions (Task 3.24) ──────────────────────────

    /// <inheritdoc />
    public async Task<IReadOnlyList<string>> GetEffectivePermissionsAsync(Guid userId, CancellationToken ct)
    {
        // Direct role permissions
        List<string> directPermissions = await _db.UserRoles
            .Where(ur => ur.UserId == userId)
            .SelectMany(ur => ur.Role.Permissions)
            .Select(rp => rp.Permission)
            .ToListAsync(ct);

        // Group-inherited role permissions (query via GroupRoles joined on user's groups)
        List<Guid> userGroupIds = await _db.GroupMembers
            .Where(gm => gm.UserId == userId)
            .Select(gm => gm.GroupId)
            .ToListAsync(ct);

        List<string> groupPermissions = await _db.GroupRoles
            .Where(gr => userGroupIds.Contains(gr.GroupId))
            .SelectMany(gr => gr.Role.Permissions)
            .Select(rp => rp.Permission)
            .ToListAsync(ct);

        // Merge and deduplicate
        return directPermissions
            .Union(groupPermissions)
            .OrderBy(p => p)
            .ToList();
    }
}
