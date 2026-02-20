namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of credential stuffing detection analysis.
/// </summary>
public sealed record CredentialStuffingResult(
    bool IsCredentialStuffing,
    int SuspiciousScore,
    int FailedAttemptsInWindow,
    int UniqueUsernamesAttempted,
    int UniqueIpsUsed,
    string? Reason);
