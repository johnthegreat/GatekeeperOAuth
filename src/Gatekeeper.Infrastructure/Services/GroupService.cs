using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages groups and their memberships.
/// </summary>
public sealed class GroupService : IGroupService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<GroupService> _logger;

    public GroupService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<GroupService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<Group?> FindByIdAsync(Guid id, CancellationToken ct)
    {
        return await _db.Groups
            .Include(g => g.Members)
            .FirstOrDefaultAsync(g => g.Id == id, ct);
    }

    /// <inheritdoc />
    public async Task<Group?> FindByNameAsync(Guid tenantId, string name, CancellationToken ct)
    {
        return await _db.Groups
            .FirstOrDefaultAsync(g => g.TenantId == tenantId && g.Name == name, ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Group>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct)
    {
        return await _db.Groups
            .Where(g => g.TenantId == tenantId)
            .OrderBy(g => g.Name)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<Group> CreateAsync(Group group, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        DateTimeOffset now = DateTimeOffset.UtcNow;

        group.Id = Guid.NewGuid();
        group.TenantId = tenantId;
        group.IsActive = true;
        group.CreatedAt = now;
        group.UpdatedAt = now;

        _db.Groups.Add(group);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.AdminActionPerformed,
            tenantId,
            ActorType.Admin,
            null,
            "Group",
            group.Id.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["action"] = "created",
                ["name"] = group.Name
            }), ct);

        _logger.LogInformation("Created group {GroupId} ({Name})", group.Id, group.Name);

        return group;
    }

    /// <inheritdoc />
    public async Task<Group> UpdateAsync(Group group, CancellationToken ct)
    {
        group.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated group {GroupId}", group.Id);

        return group;
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        Group? group = await _db.Groups.FindAsync([id], ct)
            ?? throw new InvalidOperationException("Group not found.");

        _db.Groups.Remove(group);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted group {GroupId}", id);
    }

    /// <inheritdoc />
    public async Task<GroupMember> AddMemberAsync(Guid groupId, Guid userId, CancellationToken ct)
    {
        bool exists = await _db.GroupMembers
            .AnyAsync(gm => gm.GroupId == groupId && gm.UserId == userId, ct);

        if (exists)
            throw new InvalidOperationException("User is already a member of this group.");

        var member = new GroupMember
        {
            Id = Guid.NewGuid(),
            GroupId = groupId,
            UserId = userId,
            JoinedAt = DateTimeOffset.UtcNow
        };

        _db.GroupMembers.Add(member);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Added user {UserId} to group {GroupId}", userId, groupId);

        return member;
    }

    /// <inheritdoc />
    public async Task RemoveMemberAsync(Guid groupId, Guid userId, CancellationToken ct)
    {
        var members = await _db.GroupMembers
            .Where(gm => gm.GroupId == groupId && gm.UserId == userId)
            .ToListAsync(ct);

        if (members.Count == 0)
            throw new InvalidOperationException("User is not a member of this group.");

        _db.GroupMembers.RemoveRange(members);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Removed user {UserId} from group {GroupId}", userId, groupId);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<GroupMember>> ListMembersAsync(Guid groupId, int page, int pageSize, CancellationToken ct)
    {
        return await _db.GroupMembers
            .Include(gm => gm.User)
            .Where(gm => gm.GroupId == groupId)
            .OrderBy(gm => gm.JoinedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Group>> ListUserGroupsAsync(Guid userId, CancellationToken ct)
    {
        return await _db.GroupMembers
            .Where(gm => gm.UserId == userId)
            .Select(gm => gm.Group)
            .OrderBy(g => g.Name)
            .ToListAsync(ct);
    }
}
