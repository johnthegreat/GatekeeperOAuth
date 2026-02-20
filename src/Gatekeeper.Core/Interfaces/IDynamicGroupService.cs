namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for evaluating and synchronising dynamic group membership based on JSON rules.
/// Dynamic groups derive their member set automatically from user attributes rather than
/// requiring explicit membership management.
/// </summary>
public interface IDynamicGroupService
{
    /// <summary>
    /// Evaluates the membership rule of the specified dynamic group against all users
    /// in the tenant and returns the IDs of users who match the rule.
    /// </summary>
    /// <param name="groupId">The unique identifier of the dynamic group.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// A list of <see cref="Guid"/> values representing user IDs that satisfy the
    /// group's membership rule. Returns an empty list if the group has no rule or
    /// is not dynamic.
    /// </returns>
    Task<List<Guid>> EvaluateMembershipRuleAsync(Guid groupId, CancellationToken ct);

    /// <summary>
    /// Checks whether a specific user matches the membership rule of the dynamic group.
    /// </summary>
    /// <param name="groupId">The unique identifier of the dynamic group.</param>
    /// <param name="userId">The unique identifier of the user to test.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// <c>true</c> if the user satisfies the group's rule; <c>false</c> otherwise.
    /// Also returns <c>false</c> if the group is not dynamic or has no rule configured.
    /// </returns>
    Task<bool> IsUserInDynamicGroupAsync(Guid groupId, Guid userId, CancellationToken ct);

    /// <summary>
    /// Synchronises the <see cref="Models.GroupMember"/> records for the specified dynamic
    /// group by adding users who now match the rule and removing those who no longer match.
    /// Publishes <c>DynamicGroupMembershipChanged</c> events for each change.
    /// </summary>
    /// <param name="groupId">The unique identifier of the dynamic group to sync.</param>
    /// <param name="ct">Cancellation token.</param>
    Task SyncDynamicGroupMembersAsync(Guid groupId, CancellationToken ct);
}
