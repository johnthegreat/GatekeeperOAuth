using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Adapter interface for service mesh external authorization.
/// Supports Istio ext_authz, Linkerd policy server, and generic mesh integrations.
/// </summary>
public interface IServiceMeshAuthAdapter
{
    /// <summary>
    /// Evaluates a context-aware access request against all applicable policies.
    /// </summary>
    /// <param name="request">The access request with all context signals.</param>
    /// <param name="tenantId">The tenant context.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Access decision with reasoning.</returns>
    Task<ContextAwareAccessResult> EvaluateAccessAsync(
        ContextAwareAccessRequest request,
        Guid tenantId,
        CancellationToken ct);

    /// <summary>
    /// Gets all BeyondCorp access policies for a tenant.
    /// </summary>
    Task<IReadOnlyList<BeyondCorpAccessPolicy>> GetPoliciesAsync(
        Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Creates a new BeyondCorp access policy.
    /// </summary>
    Task<BeyondCorpAccessPolicy> CreatePolicyAsync(
        BeyondCorpAccessPolicy policy, CancellationToken ct);

    /// <summary>
    /// Updates an existing BeyondCorp access policy.
    /// </summary>
    Task<BeyondCorpAccessPolicy?> UpdatePolicyAsync(
        BeyondCorpAccessPolicy policy, CancellationToken ct);

    /// <summary>
    /// Deletes a BeyondCorp access policy.
    /// </summary>
    Task<bool> DeletePolicyAsync(Guid id, Guid tenantId, CancellationToken ct);
}
