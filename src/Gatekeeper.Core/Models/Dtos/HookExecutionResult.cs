namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of executing a single hook delivery attempt.
/// </summary>
public sealed record HookExecutionResult(
    bool Success,
    int HttpStatusCode,
    string? ResponseBody,
    string? ErrorMessage,
    TimeSpan Duration
);
