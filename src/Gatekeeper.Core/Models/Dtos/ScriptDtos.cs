using System.Text.Json.Serialization;
using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>DTO for a script definition.</summary>
public sealed record ScriptDefinitionDto(
    Guid Id,
    Guid TenantId,
    string Name,
    string? Description,
    string Language,
    string SourceCode,
    bool IsActive,
    int MaxExecutionMs,
    int MaxMemoryMb,
    string AllowedModulesJson,
    string ApprovalStatus,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt
);

/// <summary>Request to create or update a script definition.</summary>
public sealed record SaveScriptRequest(
    string Name,
    string? Description,
    string Language,
    string SourceCode,
    bool IsActive,
    int MaxExecutionMs,
    int MaxMemoryMb,
    string? AllowedModulesJson
);

/// <summary>Context injected into a script at execution time.</summary>
public sealed record ScriptContext(
    Dictionary<string, object>? User,
    Dictionary<string, object>? Client,
    List<string>? Scopes,
    Dictionary<string, object>? Environment,
    Dictionary<string, string>? Parameters
);

/// <summary>Result of a script execution.</summary>
public sealed record ScriptExecutionResult(
    bool Success,
    object? Output,
    string? Error,
    int DurationMs,
    List<string>? Logs
);

/// <summary>Result of script syntax validation.</summary>
public sealed record ScriptValidationResult(
    bool IsValid,
    List<string> Errors
);

/// <summary>Describes the capabilities and limits of a script engine.</summary>
public sealed record ScriptEngineCapabilities(
    string Language,
    int MaxExecutionMs,
    int MaxMemoryMb,
    List<string> BuiltInHelpers,
    List<string> BlockedApis
);

/// <summary>Execution log entry DTO.</summary>
public sealed record ScriptExecutionLogDto(
    Guid Id,
    Guid ScriptId,
    DateTimeOffset StartedAt,
    DateTimeOffset? CompletedAt,
    int DurationMs,
    bool Success,
    string? ErrorMessage
);

/// <summary>DTO for the per-tenant script security policy.</summary>
public sealed record ScriptSecurityPolicyDto(
    Guid Id,
    Guid TenantId,
    int MaxExecutionMs,
    int MaxMemoryMb,
    string AllowedModulesJson,
    string DeniedOperationsJson,
    bool RequireApproval,
    bool SignatureRequired
);

/// <summary>Request to create or update a script security policy.</summary>
public sealed record SaveScriptSecurityPolicyRequest(
    int MaxExecutionMs,
    int MaxMemoryMb,
    string? AllowedModulesJson,
    string? DeniedOperationsJson,
    bool RequireApproval,
    bool SignatureRequired
);

/// <summary>Request to test inline script code.</summary>
public sealed record TestScriptRequest(
    string Language,
    string SourceCode,
    ScriptContext? Context
);
