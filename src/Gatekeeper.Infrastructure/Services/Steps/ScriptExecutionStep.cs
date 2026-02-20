using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services.Steps;

/// <summary>
/// Authentication flow step that executes a sandboxed script (JavaScript or Python)
/// for custom logic such as claim enrichment, transformations, or external API callouts.
/// </summary>
/// <remarks>
/// <para>
/// The step config must include either <c>script_id</c> (referencing a saved
/// <see cref="Gatekeeper.Core.Models.ScriptDefinition"/>) or <c>source_code</c>
/// + <c>language</c> for inline execution.
/// </para>
/// <para>
/// The script receives the current auth flow context as a <c>context</c> object
/// and can set <c>__output</c> to pass data to subsequent steps. If the script
/// sets <c>__output</c> to a dictionary, entries are merged into the flow parameters.
/// </para>
/// </remarks>
public sealed class ScriptExecutionStep : IAuthFlowStep
{
    private readonly IScriptLibraryService _scriptLibrary;
    private readonly ILogger<ScriptExecutionStep> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="ScriptExecutionStep"/>.
    /// </summary>
    public ScriptExecutionStep(IScriptLibraryService scriptLibrary, ILogger<ScriptExecutionStep> logger)
    {
        _scriptLibrary = scriptLibrary;
        _logger = logger;
    }

    /// <inheritdoc />
    public int Order => 0;

    /// <inheritdoc />
    public async Task<AuthFlowStepResult> ExecuteAsync(AuthFlowContext context, CancellationToken ct)
    {
        var scriptContext = new ScriptContext(
            User: context.UserId != null
                ? new Dictionary<string, object> { ["id"] = context.UserId }
                : null,
            Client: new Dictionary<string, object> { ["client_id"] = context.ClientId },
            Scopes: context.Scopes?.ToList(),
            Environment: context.Claims.ToDictionary(kv => kv.Key, kv => kv.Value),
            Parameters: new Dictionary<string, string>(context.Parameters)
        );

        // Check for script_id (saved script) or inline source_code + language
        if (context.Parameters.TryGetValue("script_id", out string? scriptIdStr) &&
            Guid.TryParse(scriptIdStr, out Guid scriptId))
        {
            _logger.LogInformation(
                "ScriptExecutionStep: executing saved script {ScriptId} for client '{ClientId}'",
                scriptId, context.ClientId);

            ScriptExecutionResult result = await _scriptLibrary.ExecuteScriptAsync(scriptId, scriptContext, ct);

            if (!result.Success)
            {
                _logger.LogWarning(
                    "ScriptExecutionStep: script {ScriptId} failed for client '{ClientId}': {Error}",
                    scriptId, context.ClientId, result.Error);
                return new AuthFlowStepResult(false, null, $"Script execution failed: {result.Error}");
            }

            MergeOutputToParameters(result, context);
            return new AuthFlowStepResult(true);
        }

        if (context.Parameters.TryGetValue("source_code", out string? sourceCode) &&
            context.Parameters.TryGetValue("language", out string? languageStr) &&
            Enum.TryParse<ExpressionLanguage>(languageStr, ignoreCase: true, out var language))
        {
            _logger.LogInformation(
                "ScriptExecutionStep: executing inline {Language} script for client '{ClientId}'",
                language, context.ClientId);

            ScriptExecutionResult result = await _scriptLibrary.TestScriptAsync(language, sourceCode, scriptContext, ct);

            if (!result.Success)
            {
                _logger.LogWarning(
                    "ScriptExecutionStep: inline script failed for client '{ClientId}': {Error}",
                    context.ClientId, result.Error);
                return new AuthFlowStepResult(false, null, $"Script execution failed: {result.Error}");
            }

            MergeOutputToParameters(result, context);
            return new AuthFlowStepResult(true);
        }

        _logger.LogWarning(
            "ScriptExecutionStep: missing 'script_id' or 'source_code'+'language' for client '{ClientId}'",
            context.ClientId);
        return new AuthFlowStepResult(false, null, "ScriptExecution step requires 'script_id' or 'source_code'+'language' in config");
    }

    private static void MergeOutputToParameters(ScriptExecutionResult result, AuthFlowContext context)
    {
        if (result.Output is IDictionary<string, object> dict)
        {
            foreach (var kvp in dict)
            {
                context.Parameters[$"script_{kvp.Key}"] = kvp.Value?.ToString() ?? "";
            }
        }
        else if (result.Output != null)
        {
            context.Parameters["script_output"] = result.Output.ToString() ?? "";
        }
    }
}
