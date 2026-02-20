using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages cryptographic signing keys — generation, rotation, JWKS, encryption at rest.
/// </summary>
public interface IKeyManager
{
    /// <summary>
    /// Gets the currently active signing key for the specified algorithm.
    /// </summary>
    Task<SigningKey> GetActiveSigningKeyAsync(SigningAlgorithm algorithm, CancellationToken ct);

    /// <summary>
    /// Gets all active (non-revoked) signing keys.
    /// </summary>
    Task<IReadOnlyList<SigningKey>> GetAllActiveKeysAsync(CancellationToken ct);

    /// <summary>
    /// Rotates the signing key for the specified algorithm. The old key is marked as Rotated.
    /// </summary>
    Task<SigningKey> RotateKeyAsync(SigningAlgorithm algorithm, CancellationToken ct);

    /// <summary>
    /// Revokes a signing key by ID.
    /// </summary>
    Task RevokeKeyAsync(Guid keyId, CancellationToken ct);

    /// <summary>
    /// Returns the JWKS JSON document containing all active public keys.
    /// </summary>
    Task<string> GetJwksJsonAsync(CancellationToken ct);
}
