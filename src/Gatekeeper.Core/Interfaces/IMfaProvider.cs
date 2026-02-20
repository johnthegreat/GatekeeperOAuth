using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Multi-factor authentication provider. Phase 2+, interface defined in Phase 1.
/// </summary>
public interface IMfaProvider
{
    /// <summary>
    /// Provider type identifier (e.g. "totp", "webauthn", "sms", "push").
    /// </summary>
    string ProviderType { get; }

    /// <summary>
    /// Sets up MFA for a user (generates secret, QR URI, backup codes).
    /// </summary>
    Task<MfaSetupResult> SetupAsync(Guid userId, CancellationToken ct);

    /// <summary>
    /// Verifies an MFA code/challenge for a user.
    /// </summary>
    Task<bool> VerifyAsync(Guid userId, string code, CancellationToken ct);
}
