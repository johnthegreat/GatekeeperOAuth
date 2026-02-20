namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of a custom authentication flow step execution.
/// </summary>
public sealed record AuthFlowStepResult(
    bool Success,
    string? RedirectUri = null,
    string? Error = null
);
