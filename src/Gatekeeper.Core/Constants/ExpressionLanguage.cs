namespace Gatekeeper.Core.Constants;

/// <summary>
/// Identifies the expression language used in a policy rule or auth flow condition.
/// </summary>
public enum ExpressionLanguage
{
    /// <summary>
    /// A minimal built-in expression language supporting basic comparisons and
    /// logical operators. Suitable for simple attribute-based conditions.
    /// </summary>
    Simple = 0,

    /// <summary>
    /// Google's Common Expression Language (CEL).
    /// Provides a safe, sandboxed, Turing-incomplete expression evaluator.
    /// See https://github.com/google/cel-spec.
    /// </summary>
    Cel = 1,

    /// <summary>
    /// Open Policy Agent (OPA) Rego language.
    /// Full policy-as-code evaluated by an external OPA instance via <c>IOpaClient</c>.
    /// </summary>
    Rego = 2,

    /// <summary>
    /// Sandboxed JavaScript execution via the Jint interpreter.
    /// Supports custom transformations, claim enrichment, and API callouts within auth flows.
    /// </summary>
    JavaScript = 3,

    /// <summary>
    /// Sandboxed Python execution via a restricted subprocess.
    /// Supports custom transformations and claim enrichment within auth flows.
    /// </summary>
    Python = 4
}
