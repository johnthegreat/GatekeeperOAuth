namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of evaluating a single JSON-based rule against a context dictionary.
/// </summary>
public sealed record RuleEvaluationResult(
    bool Matched,
    string? RuleName,
    string? Action,
    List<string> Reasons
);
