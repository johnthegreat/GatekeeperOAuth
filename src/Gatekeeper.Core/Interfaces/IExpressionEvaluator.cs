using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Evaluates policy conditions and auth-flow step expressions written in a specific
/// expression language. One implementation is registered per supported language
/// and resolved by <see cref="Language"/> at runtime.
/// </summary>
public interface IExpressionEvaluator
{
    /// <summary>
    /// Gets the expression language this evaluator handles.
    /// Used by the expression engine to route evaluation requests to the correct implementation.
    /// </summary>
    ExpressionLanguage Language { get; }

    /// <summary>
    /// Evaluates an expression string against the supplied context.
    /// The expression may produce a boolean (for policy conditions) or any
    /// structured value (for enrichment expressions).
    /// </summary>
    /// <param name="expression">The expression source text to evaluate.</param>
    /// <param name="context">The evaluation context providing subject, resource, action, and environment variables.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// An <see cref="ExpressionResult"/> whose <c>Value</c> contains the expression output,
    /// or an error result if evaluation failed.
    /// </returns>
    Task<ExpressionResult> EvaluateAsync(
        string expression,
        ExpressionContext context,
        CancellationToken ct);

    /// <summary>
    /// Performs a fast, synchronous syntax check to determine whether the given expression
    /// string is syntactically valid for this language. Does not execute the expression.
    /// </summary>
    /// <param name="expression">The expression source text to check.</param>
    /// <returns><c>true</c> if the expression can be parsed; <c>false</c> otherwise.</returns>
    bool CanEvaluate(string expression);
}
