using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Persistence store for policy rules and policy sets (ABAC/PBAC engine).
/// All operations are tenant-scoped.
/// </summary>
public interface IPolicyStore
{
    // ── Policy Rules ─────────────────────────────────────────────

    /// <summary>Creates a new policy rule.</summary>
    Task<PolicyRule> CreateRuleAsync(PolicyRule rule, CancellationToken ct);

    /// <summary>Updates an existing policy rule.</summary>
    Task<PolicyRule> UpdateRuleAsync(PolicyRule rule, CancellationToken ct);

    /// <summary>Deletes a policy rule by its identifier.</summary>
    Task DeleteRuleAsync(Guid ruleId, CancellationToken ct);

    /// <summary>Gets a policy rule by its identifier.</summary>
    Task<PolicyRule?> GetRuleByIdAsync(Guid ruleId, CancellationToken ct);

    /// <summary>Lists policy rules for a tenant with pagination.</summary>
    Task<IReadOnlyList<PolicyRule>> ListRulesAsync(Guid tenantId, int page, int pageSize, CancellationToken ct);

    /// <summary>Lists policy rules belonging to a specific policy set.</summary>
    Task<IReadOnlyList<PolicyRule>> ListRulesByPolicySetAsync(Guid policySetId, CancellationToken ct);

    // ── Policy Sets ──────────────────────────────────────────────

    /// <summary>Creates a new policy set.</summary>
    Task<PolicySet> CreatePolicySetAsync(PolicySet policySet, CancellationToken ct);

    /// <summary>Updates an existing policy set.</summary>
    Task<PolicySet> UpdatePolicySetAsync(PolicySet policySet, CancellationToken ct);

    /// <summary>Deletes a policy set by its identifier.</summary>
    Task DeletePolicySetAsync(Guid policySetId, CancellationToken ct);

    /// <summary>Gets a policy set by its identifier, including its rules.</summary>
    Task<PolicySet?> GetPolicySetByIdAsync(Guid policySetId, CancellationToken ct);

    /// <summary>Lists policy sets for a tenant with pagination.</summary>
    Task<IReadOnlyList<PolicySet>> ListPolicySetsAsync(Guid tenantId, int page, int pageSize, CancellationToken ct);

    /// <summary>Gets all active policy sets for a tenant, including their active rules.</summary>
    Task<IReadOnlyList<PolicySet>> GetActivePolicySetsAsync(Guid tenantId, CancellationToken ct);
}
