namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of a context-aware access evaluation.
/// </summary>
/// <param name="Allowed">Whether access is allowed.</param>
/// <param name="Reason">Human-readable reason for the decision.</param>
/// <param name="PolicyId">ID of the policy that produced the decision.</param>
/// <param name="PolicyName">Name of the policy that produced the decision.</param>
/// <param name="DeviceTrustScore">Evaluated device trust score.</param>
/// <param name="UserRiskScore">Evaluated user risk score.</param>
/// <param name="MfaRequired">Whether MFA step-up is required.</param>
/// <param name="EvaluatedSignals">Dictionary of all signals evaluated.</param>
public sealed record ContextAwareAccessResult(
    bool Allowed,
    string? Reason = null,
    Guid? PolicyId = null,
    string? PolicyName = null,
    int? DeviceTrustScore = null,
    int? UserRiskScore = null,
    bool MfaRequired = false,
    IReadOnlyDictionary<string, string>? EvaluatedSignals = null
);
