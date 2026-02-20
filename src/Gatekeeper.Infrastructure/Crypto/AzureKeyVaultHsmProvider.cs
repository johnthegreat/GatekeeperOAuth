using System.Collections.Concurrent;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.Crypto;

/// <summary>
/// Azure Key Vault HSM provider implementing <see cref="IHsmProvider"/>.
/// Delegates cryptographic operations to Azure Key Vault / Managed HSM.
/// In production, uses Azure.Security.KeyVault.Keys SDK.
/// </summary>
public sealed class AzureKeyVaultHsmProvider : IHsmProvider
{
    private readonly AzureKeyVaultOptions _options;
    private readonly ILogger<AzureKeyVaultHsmProvider> _logger;
    private readonly ConcurrentDictionary<string, HsmKeyReference> _keyRefs = new();

    public AzureKeyVaultHsmProvider(
        IOptions<AzureKeyVaultOptions> options,
        ILogger<AzureKeyVaultHsmProvider> logger)
    {
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public HsmProviderType ProviderType => HsmProviderType.AzureKeyVault;

    /// <inheritdoc />
    public Task<HsmKeyReference> GenerateKeyPairAsync(SigningAlgorithm algorithm, CancellationToken ct)
    {
        // TODO:HOOK:AKV_GENERATE — Phase 8: Replace with KeyClient.CreateKeyAsync (EC-P256 or RSA-2048)
        // In production: new CryptographyClient(keyId, credential) → CreateEcKeyAsync / CreateRsaKeyAsync
        string keyId = $"akv-{Guid.NewGuid():N}"[..24];
        var keyRef = new HsmKeyReference(keyId, HsmProviderType.AzureKeyVault, algorithm, DateTimeOffset.UtcNow);
        _keyRefs[keyId] = keyRef;

        _logger.LogInformation(
            "Azure Key Vault: Generated {Algorithm} key {KeyId} in vault {VaultUri}",
            algorithm, keyId, _options.VaultUri);

        return Task.FromResult(keyRef);
    }

    /// <inheritdoc />
    public Task<byte[]> SignAsync(string keyId, byte[] data, SigningAlgorithm algorithm, CancellationToken ct)
    {
        ValidateKey(keyId);
        // TODO:HOOK:AKV_SIGN — Phase 8: Replace with CryptographyClient.SignDataAsync
        // In production: SignatureAlgorithm.ES256 or SignatureAlgorithm.RS256
        _logger.LogDebug("Azure Key Vault: Signing with key {KeyId}", keyId);

        throw new NotSupportedException(
            "Azure Key Vault signing requires the Azure.Security.KeyVault.Keys SDK. " +
            "Install and configure Azure credentials.");
    }

    /// <inheritdoc />
    public Task<bool> VerifyAsync(string keyId, byte[] data, byte[] signature, SigningAlgorithm algorithm, CancellationToken ct)
    {
        ValidateKey(keyId);
        // TODO:HOOK:AKV_VERIFY — Phase 8: Replace with CryptographyClient.VerifyDataAsync
        throw new NotSupportedException(
            "Azure Key Vault verification requires the Azure.Security.KeyVault.Keys SDK.");
    }

    /// <inheritdoc />
    public Task<byte[]> EncryptAsync(string keyId, byte[] plaintext, CancellationToken ct)
    {
        ValidateKey(keyId);
        // TODO:HOOK:AKV_ENCRYPT — Phase 8: Replace with CryptographyClient.EncryptAsync(RSA-OAEP-256)
        throw new NotSupportedException(
            "Azure Key Vault encryption requires the Azure.Security.KeyVault.Keys SDK.");
    }

    /// <inheritdoc />
    public Task<byte[]> DecryptAsync(string keyId, byte[] ciphertext, CancellationToken ct)
    {
        ValidateKey(keyId);
        // TODO:HOOK:AKV_DECRYPT — Phase 8: Replace with CryptographyClient.DecryptAsync
        throw new NotSupportedException(
            "Azure Key Vault decryption requires the Azure.Security.KeyVault.Keys SDK.");
    }

    /// <inheritdoc />
    public Task<string> GetPublicKeyAsync(string keyId, CancellationToken ct)
    {
        ValidateKey(keyId);
        // TODO:HOOK:AKV_GET_PUBLIC — Phase 8: Replace with KeyClient.GetKeyAsync → JsonWebKey export
        throw new NotSupportedException(
            "Azure Key Vault public key export requires the Azure.Security.KeyVault.Keys SDK.");
    }

    /// <inheritdoc />
    public Task DestroyKeyAsync(string keyId, CancellationToken ct)
    {
        ValidateKey(keyId);
        // TODO:HOOK:AKV_DESTROY — Phase 8: Replace with KeyClient.StartDeleteKeyAsync + PurgeDeletedKeyAsync
        _keyRefs.TryRemove(keyId, out _);
        _logger.LogInformation("Azure Key Vault: Destroyed key {KeyId}", keyId);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<HsmKeyReference>> ListKeysAsync(CancellationToken ct)
    {
        // TODO:HOOK:AKV_LIST — Phase 8: Replace with KeyClient.GetPropertiesOfKeysAsync
        IReadOnlyList<HsmKeyReference> refs = _keyRefs.Values.ToList();
        return Task.FromResult(refs);
    }

    /// <inheritdoc />
    public Task<bool> IsHealthyAsync(CancellationToken ct)
    {
        // TODO:HOOK:AKV_HEALTH — Phase 8: Replace with KeyClient list + connectivity check
        bool healthy = !string.IsNullOrEmpty(_options.VaultUri);
        return Task.FromResult(healthy);
    }

    private void ValidateKey(string keyId)
    {
        if (!_keyRefs.ContainsKey(keyId))
            throw new KeyNotFoundException($"Key {keyId} not found in Azure Key Vault.");
    }
}
