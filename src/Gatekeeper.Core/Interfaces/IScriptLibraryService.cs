using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages the script library — CRUD operations for <see cref="ScriptDefinition"/>
/// entities and script execution with audit logging.
/// </summary>
public interface IScriptLibraryService
{
    /// <summary>Lists all scripts for the current tenant.</summary>
    Task<List<ScriptDefinitionDto>> ListScriptsAsync(CancellationToken ct);

    /// <summary>Gets a script by ID.</summary>
    Task<ScriptDefinitionDto?> GetScriptAsync(Guid id, CancellationToken ct);

    /// <summary>Creates a new script definition.</summary>
    Task<ScriptDefinitionDto> CreateScriptAsync(SaveScriptRequest request, CancellationToken ct);

    /// <summary>Updates an existing script definition.</summary>
    Task<ScriptDefinitionDto?> UpdateScriptAsync(Guid id, SaveScriptRequest request, CancellationToken ct);

    /// <summary>Deletes a script definition.</summary>
    Task<bool> DeleteScriptAsync(Guid id, CancellationToken ct);

    /// <summary>
    /// Executes a script by ID with the given context and returns the result.
    /// Logs the execution in <see cref="ScriptExecutionLog"/>.
    /// </summary>
    Task<ScriptExecutionResult> ExecuteScriptAsync(Guid scriptId, ScriptContext context, CancellationToken ct);

    /// <summary>
    /// Executes inline source code (for testing) without requiring a saved definition.
    /// </summary>
    Task<ScriptExecutionResult> TestScriptAsync(ExpressionLanguage language, string sourceCode, ScriptContext context, CancellationToken ct);

    /// <summary>Gets the security policy for the current tenant.</summary>
    Task<ScriptSecurityPolicyDto?> GetSecurityPolicyAsync(CancellationToken ct);

    /// <summary>Creates or updates the security policy for the current tenant.</summary>
    Task<ScriptSecurityPolicyDto> SaveSecurityPolicyAsync(SaveScriptSecurityPolicyRequest request, CancellationToken ct);

    /// <summary>Approves a pending script.</summary>
    Task<bool> ApproveScriptAsync(Guid id, CancellationToken ct);

    /// <summary>Rejects a pending script.</summary>
    Task<bool> RejectScriptAsync(Guid id, CancellationToken ct);

    /// <summary>Lists execution logs for a script.</summary>
    Task<List<ScriptExecutionLogDto>> GetExecutionLogsAsync(Guid scriptId, CancellationToken ct);
}
