namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// MFA verification request during login.
/// </summary>
public sealed record MfaVerifyRequest(string MfaToken, string Code, bool RememberDevice = false);

/// <summary>
/// MFA setup confirmation request (verifies initial TOTP code).
/// </summary>
public sealed record MfaConfirmSetupRequest(string Code);
