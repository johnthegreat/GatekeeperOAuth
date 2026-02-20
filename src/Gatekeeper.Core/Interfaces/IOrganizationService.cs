using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for managing organizations and their memberships.
/// </summary>
public interface IOrganizationService
{
    /// <summary>Finds an organization by its unique identifier.</summary>
    Task<Organization?> FindByIdAsync(Guid id, CancellationToken ct);

    /// <summary>Finds an organization by its slug within a tenant.</summary>
    Task<Organization?> FindBySlugAsync(Guid tenantId, string slug, CancellationToken ct);

    /// <summary>Lists organizations for a tenant with pagination.</summary>
    Task<IReadOnlyList<Organization>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct);

    /// <summary>Creates a new organization.</summary>
    Task<Organization> CreateAsync(Organization organization, CancellationToken ct);

    /// <summary>Updates an existing organization.</summary>
    Task<Organization> UpdateAsync(Organization organization, CancellationToken ct);

    /// <summary>Deletes an organization by its identifier.</summary>
    Task DeleteAsync(Guid id, CancellationToken ct);

    /// <summary>Adds a user as a member of an organization with the specified role.</summary>
    Task<OrganizationMember> AddMemberAsync(Guid organizationId, Guid userId, OrganizationMemberRole role, CancellationToken ct);

    /// <summary>Removes a user from an organization.</summary>
    Task RemoveMemberAsync(Guid organizationId, Guid userId, CancellationToken ct);

    /// <summary>Lists members of an organization with pagination.</summary>
    Task<IReadOnlyList<OrganizationMember>> ListMembersAsync(Guid organizationId, int page, int pageSize, CancellationToken ct);

    /// <summary>Gets a specific membership record.</summary>
    Task<OrganizationMember?> GetMemberAsync(Guid organizationId, Guid userId, CancellationToken ct);
}
