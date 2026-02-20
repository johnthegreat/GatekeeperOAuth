using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Evaluates authorization policies (RBAC, ABAC, custom rules).
/// Phase 3+, interface defined in Phase 1.
/// </summary>
public interface IPolicyEvaluator
{
    /// <summary>
    /// Evaluates a named policy against the provided context.
    /// </summary>
    /// <param name="policy">Policy name or expression.</param>
    /// <param name="context">Key-value context data for evaluation.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>True if the policy allows access; false otherwise.</returns>
    Task<bool> EvaluateAsync(string policy, IDictionary<string, object> context, CancellationToken ct);

    /// <summary>
    /// Evaluates policies with full ABAC context including subject, resource,
    /// action, and environment attributes.
    /// </summary>
    /// <param name="request">The full ABAC evaluation request.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A detailed evaluation result including matched rules and reasons.</returns>
    Task<PolicyEvaluationResult> EvaluateAsync(PolicyEvaluationRequest request, CancellationToken ct);
}
