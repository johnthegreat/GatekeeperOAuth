using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Admin-facing signing key management service.
/// </summary>
public interface ISigningKeyService
{
    /// <summary>Lists all signing keys.</summary>
    Task<IReadOnlyList<SigningKey>> ListAsync(CancellationToken ct);

    /// <summary>Rotates the active key for the specified algorithm.</summary>
    Task<SigningKey> RotateAsync(SigningAlgorithm algorithm, CancellationToken ct);

    /// <summary>Revokes a key by ID.</summary>
    Task RevokeAsync(Guid keyId, CancellationToken ct);
}
