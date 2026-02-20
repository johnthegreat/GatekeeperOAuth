namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of a login attempt.
/// </summary>
public sealed record LoginResult(
    bool Success,
    Guid? UserId = null,
    string? SessionToken = null,
    bool RequiresMfa = false,
    string? MfaChallengeToken = null,
    string? Error = null,
    string? ErrorDescription = null
);
