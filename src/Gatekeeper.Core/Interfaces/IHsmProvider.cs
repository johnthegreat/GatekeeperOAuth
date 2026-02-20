using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Hardware Security Module provider abstraction.
/// Supports key generation, signing, verification, encryption, and destruction
/// without exposing private key material outside the HSM boundary.
/// </summary>
public interface IHsmProvider
{
    /// <summary>The HSM provider type (Software, AwsCloudHsm, AzureKeyVault, Pkcs11).</summary>
    HsmProviderType ProviderType { get; }

    /// <summary>Generates a key pair inside the HSM for the specified algorithm.</summary>
    Task<HsmKeyReference> GenerateKeyPairAsync(SigningAlgorithm algorithm, CancellationToken ct);

    /// <summary>Signs data using a key stored in the HSM.</summary>
    Task<byte[]> SignAsync(string keyId, byte[] data, SigningAlgorithm algorithm, CancellationToken ct);

    /// <summary>Verifies a signature using a key stored in the HSM.</summary>
    Task<bool> VerifyAsync(string keyId, byte[] data, byte[] signature, SigningAlgorithm algorithm, CancellationToken ct);

    /// <summary>Encrypts data using a key stored in the HSM.</summary>
    Task<byte[]> EncryptAsync(string keyId, byte[] plaintext, CancellationToken ct);

    /// <summary>Decrypts data using a key stored in the HSM.</summary>
    Task<byte[]> DecryptAsync(string keyId, byte[] ciphertext, CancellationToken ct);

    /// <summary>Retrieves the public key in JWK JSON format for a given key ID.</summary>
    Task<string> GetPublicKeyAsync(string keyId, CancellationToken ct);

    /// <summary>Destroys a key in the HSM. Irreversible.</summary>
    Task DestroyKeyAsync(string keyId, CancellationToken ct);

    /// <summary>Lists all key references managed by this provider.</summary>
    Task<IReadOnlyList<HsmKeyReference>> ListKeysAsync(CancellationToken ct);

    /// <summary>Health check — verifies connectivity to the HSM.</summary>
    Task<bool> IsHealthyAsync(CancellationToken ct);
}

/// <summary>
/// Reference to a key stored in an HSM. Does not contain private key material.
/// </summary>
public sealed record HsmKeyReference(
    string KeyId,
    HsmProviderType Provider,
    SigningAlgorithm Algorithm,
    DateTimeOffset CreatedAt);
