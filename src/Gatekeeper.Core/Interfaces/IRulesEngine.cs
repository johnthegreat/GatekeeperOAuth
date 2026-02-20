using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Evaluates JSON-based rule definitions against a context dictionary.
/// Rules define conditions and actions that can be used to make
/// authorization decisions during authentication flows.
/// </summary>
public interface IRulesEngine
{
    /// <summary>
    /// Evaluates a single JSON rule definition against the provided context.
    /// </summary>
    /// <param name="ruleDefinitionJson">
    /// JSON string defining the rule. Expected format:
    /// {"name":"rule1","conditions":[{"field":"...","operator":"...","value":"..."}],"action":"allow|deny|stepUp"}
    /// </param>
    /// <param name="context">Key-value pairs representing the evaluation context (e.g., user attributes, request metadata).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The evaluation result indicating whether the rule matched and the action to take.</returns>
    Task<RuleEvaluationResult> EvaluateAsync(
        string ruleDefinitionJson,
        IDictionary<string, object> context,
        CancellationToken ct);

    /// <summary>
    /// Evaluates multiple JSON rule definitions against the provided context.
    /// Each rule is evaluated independently.
    /// </summary>
    /// <param name="ruleDefinitions">Collection of JSON rule definition strings.</param>
    /// <param name="context">Key-value pairs representing the evaluation context.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A list of evaluation results, one per rule definition.</returns>
    Task<List<RuleEvaluationResult>> EvaluateAllAsync(
        IEnumerable<string> ruleDefinitions,
        IDictionary<string, object> context,
        CancellationToken ct);
}
