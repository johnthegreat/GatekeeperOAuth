namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of MFA provider setup for a user.
/// </summary>
public sealed record MfaSetupResult(
    bool Success,
    string? Secret = null,
    string? QrCodeUri = null,
    IReadOnlyList<string>? BackupCodes = null,
    string? Error = null
);
