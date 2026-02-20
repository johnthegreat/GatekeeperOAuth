using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Client for querying an Open Policy Agent (OPA) instance to evaluate
/// Rego policies as part of the Gatekeeper policy engine.
/// Fail-secure: any communication error must produce a deny result.
/// </summary>
public interface IOpaClient
{
    /// <summary>
    /// Sends a policy query to the OPA server and returns the evaluation result.
    /// The policy path maps to a Rego package/rule path in OPA
    /// (e.g., <c>"gatekeeper/authz/allow"</c>).
    /// </summary>
    /// <param name="policyPath">
    /// The dot-separated OPA policy path to query (e.g., <c>"gatekeeper.authz.allow"</c>).
    /// </param>
    /// <param name="context">
    /// The evaluation context that is serialised as the OPA <c>input</c> document.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// An <see cref="ExpressionResult"/> wrapping the OPA decision.
    /// Returns a failed result (deny) on any transport or parsing error.
    /// </returns>
    Task<ExpressionResult> QueryAsync(
        string policyPath,
        ExpressionContext context,
        CancellationToken ct);

    /// <summary>
    /// Checks whether the OPA server is reachable and healthy.
    /// Used by health-check endpoints and circuit-breaker logic.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns><c>true</c> if OPA responds to a health probe; <c>false</c> otherwise.</returns>
    Task<bool> IsAvailableAsync(CancellationToken ct);
}
