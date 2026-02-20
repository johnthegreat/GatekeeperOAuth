using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Encrypts signed JWT tokens into JWE format per RFC 7516.
/// Supports RSA-OAEP, ECDH-ES, and AES key wrap algorithms.
/// </summary>
public interface ITokenEncryptionService
{
    /// <summary>
    /// Encrypts a signed JWT (JWS) into a JWE using the client's registered encryption key.
    /// Returns the original JWS if the client has no encryption key configured for the given purpose.
    /// </summary>
    /// <param name="signedJwt">The compact-serialized JWS to encrypt.</param>
    /// <param name="clientId">The internal client identifier used to look up JWE configuration.</param>
    /// <param name="purpose">Determines which client encryption fields to consult (IdToken, AccessToken, etc.).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A compact-serialized JWE containing the nested JWS, or the original JWS if encryption is not configured.</returns>
    Task<string> EncryptTokenAsync(string signedJwt, Guid clientId, TokenEncryptionPurpose purpose, CancellationToken ct = default);

    /// <summary>
    /// Creates a new encryption key pair for server-side encryption.
    /// The private key is encrypted at rest with AES-256-GCM.
    /// </summary>
    /// <param name="algorithm">The key management algorithm (e.g., "RSA-OAEP", "ECDH-ES", "A256KW").</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The newly created encryption key.</returns>
    Task<EncryptionKey> CreateEncryptionKeyAsync(string algorithm, CancellationToken ct = default);

    /// <summary>
    /// Gets the active encryption key for the given algorithm.
    /// </summary>
    /// <param name="algorithm">The key management algorithm.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The active encryption key, or <c>null</c> if none exists.</returns>
    Task<EncryptionKey?> GetActiveKeyAsync(string algorithm, CancellationToken ct = default);

    /// <summary>
    /// Rotates encryption keys: creates new active keys and marks old ones as inactive.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    Task RotateKeysAsync(CancellationToken ct = default);
}

/// <summary>
/// Purpose of token encryption, determining which client JWE configuration fields to consult.
/// </summary>
public enum TokenEncryptionPurpose
{
    /// <summary>Encrypt an access token.</summary>
    AccessToken,

    /// <summary>Encrypt an ID token.</summary>
    IdToken,

    /// <summary>Encrypt a userinfo response.</summary>
    UserinfoResponse,

    /// <summary>Encrypt/decrypt a request object.</summary>
    RequestObject
}
