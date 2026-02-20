using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for managing groups and their memberships.
/// </summary>
public interface IGroupService
{
    /// <summary>Finds a group by its unique identifier.</summary>
    Task<Group?> FindByIdAsync(Guid id, CancellationToken ct);

    /// <summary>Finds a group by name within a tenant.</summary>
    Task<Group?> FindByNameAsync(Guid tenantId, string name, CancellationToken ct);

    /// <summary>Lists groups for a tenant with pagination.</summary>
    Task<IReadOnlyList<Group>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct);

    /// <summary>Creates a new group.</summary>
    Task<Group> CreateAsync(Group group, CancellationToken ct);

    /// <summary>Updates an existing group.</summary>
    Task<Group> UpdateAsync(Group group, CancellationToken ct);

    /// <summary>Deletes a group by its identifier.</summary>
    Task DeleteAsync(Guid id, CancellationToken ct);

    /// <summary>Adds a user to a group.</summary>
    Task<GroupMember> AddMemberAsync(Guid groupId, Guid userId, CancellationToken ct);

    /// <summary>Removes a user from a group.</summary>
    Task RemoveMemberAsync(Guid groupId, Guid userId, CancellationToken ct);

    /// <summary>Lists members of a group with pagination.</summary>
    Task<IReadOnlyList<GroupMember>> ListMembersAsync(Guid groupId, int page, int pageSize, CancellationToken ct);

    /// <summary>Lists groups that a user belongs to.</summary>
    Task<IReadOnlyList<Group>> ListUserGroupsAsync(Guid userId, CancellationToken ct);
}
