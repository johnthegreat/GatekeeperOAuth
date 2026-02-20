namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of an ABAC policy evaluation, including whether access is allowed,
/// the overall effect, and details of matched rules.
/// </summary>
public sealed record PolicyEvaluationResult
{
    /// <summary>Whether access is allowed.</summary>
    public bool Allowed { get; init; }

    /// <summary>The overall effect determined by the policy engine.</summary>
    public string Effect { get; init; } = string.Empty;

    /// <summary>Rules that matched and contributed to the decision.</summary>
    public IReadOnlyList<MatchedRule> MatchedRules { get; init; } = [];

    /// <summary>Reasons for the decision.</summary>
    public IReadOnlyList<string> Reasons { get; init; } = [];
}

/// <summary>
/// A rule that matched during policy evaluation.
/// </summary>
public sealed record MatchedRule
{
    /// <summary>Unique identifier of the matched rule.</summary>
    public Guid RuleId { get; init; }

    /// <summary>Name of the matched rule.</summary>
    public string RuleName { get; init; } = string.Empty;

    /// <summary>The effect of the matched rule (Allow or Deny).</summary>
    public string Effect { get; init; } = string.Empty;
}
