using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Executes scripts in a sandboxed environment. One implementation per supported
/// <see cref="ExpressionLanguage"/> (JavaScript, Python).
/// </summary>
public interface IScriptEngine
{
    /// <summary>The script language this engine handles.</summary>
    ExpressionLanguage Language { get; }

    /// <summary>
    /// Executes a script with the provided context and returns a structured result.
    /// </summary>
    /// <param name="sourceCode">The script source code.</param>
    /// <param name="context">Contextual variables injected into the script scope.</param>
    /// <param name="maxExecutionMs">Timeout in milliseconds.</param>
    /// <param name="maxMemoryMb">Memory limit in megabytes.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The execution result including output, duration, and any errors.</returns>
    Task<ScriptExecutionResult> ExecuteAsync(
        string sourceCode,
        ScriptContext context,
        int maxExecutionMs,
        int maxMemoryMb,
        CancellationToken ct);

    /// <summary>
    /// Validates the syntax of a script without executing it.
    /// </summary>
    /// <param name="sourceCode">The script source code to validate.</param>
    /// <returns>A validation result with success status and any syntax errors.</returns>
    ScriptValidationResult ValidateSyntax(string sourceCode);

    /// <summary>
    /// Returns the capabilities and limits of this engine.
    /// </summary>
    ScriptEngineCapabilities GetCapabilities();
}
