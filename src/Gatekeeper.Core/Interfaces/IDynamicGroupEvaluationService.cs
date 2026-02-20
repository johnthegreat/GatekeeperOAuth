namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Orchestrates background re-evaluation of all dynamic groups within the system.
/// Intended to be called periodically by a hosted service to keep dynamic group
/// memberships up to date as user attributes change.
/// </summary>
public interface IDynamicGroupEvaluationService
{
    /// <summary>
    /// Iterates all dynamic groups across all tenants and synchronises their membership
    /// by invoking <see cref="IDynamicGroupService.SyncDynamicGroupMembersAsync"/> for each.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    Task EvaluateAllDynamicGroupsAsync(CancellationToken ct);

    /// <summary>
    /// Re-evaluates and synchronises the membership of a single dynamic group.
    /// </summary>
    /// <param name="groupId">The unique identifier of the group to evaluate.</param>
    /// <param name="ct">Cancellation token.</param>
    Task EvaluateGroupAsync(Guid groupId, CancellationToken ct);
}
