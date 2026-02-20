using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for navigating and modifying organization hierarchies.
/// Supports ancestor/descendant traversal, moves, and depth queries.
/// </summary>
public interface IOrganizationHierarchyService
{
    /// <summary>
    /// Returns all ancestor organizations of the specified organization,
    /// ordered from immediate parent up to root.
    /// </summary>
    /// <param name="organizationId">The ID of the organization to query.</param>
    /// <param name="ct">Cancellation token.</param>
    Task<List<Organization>> GetAncestorsAsync(Guid organizationId, CancellationToken ct);

    /// <summary>
    /// Returns all descendant organizations of the specified organization
    /// (all children, grandchildren, etc.), in breadth-first order.
    /// </summary>
    /// <param name="organizationId">The ID of the organization to query.</param>
    /// <param name="ct">Cancellation token.</param>
    Task<List<Organization>> GetDescendantsAsync(Guid organizationId, CancellationToken ct);

    /// <summary>
    /// Moves an organization to a new parent. Validates circular reference prevention
    /// and enforces maximum depth constraints.
    /// Pass <c>null</c> for <paramref name="newParentId"/> to promote to a root organization.
    /// </summary>
    /// <param name="organizationId">The ID of the organization to move.</param>
    /// <param name="newParentId">The ID of the new parent, or null to make it a root.</param>
    /// <param name="ct">Cancellation token.</param>
    Task MoveAsync(Guid organizationId, Guid? newParentId, CancellationToken ct);

    /// <summary>
    /// Returns the depth of the specified organization in its hierarchy.
    /// A root organization has depth 0; its immediate children have depth 1, etc.
    /// </summary>
    /// <param name="organizationId">The ID of the organization to query.</param>
    /// <param name="ct">Cancellation token.</param>
    Task<int> GetDepthAsync(Guid organizationId, CancellationToken ct);
}
