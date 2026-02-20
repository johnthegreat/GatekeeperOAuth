using System.Collections.Concurrent;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.Crypto;

/// <summary>
/// AWS CloudHSM provider implementing <see cref="IHsmProvider"/>.
/// Delegates cryptographic operations to AWS CloudHSM via PKCS#11.
/// In production, this would use the AWS CloudHSM Client SDK.
/// </summary>
public sealed class AwsCloudHsmProvider : IHsmProvider
{
    private readonly AwsCloudHsmOptions _options;
    private readonly ILogger<AwsCloudHsmProvider> _logger;
    private readonly ConcurrentDictionary<string, HsmKeyReference> _keyRefs = new();

    public AwsCloudHsmProvider(
        IOptions<AwsCloudHsmOptions> options,
        ILogger<AwsCloudHsmProvider> logger)
    {
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public HsmProviderType ProviderType => HsmProviderType.AwsCloudHsm;

    /// <inheritdoc />
    public Task<HsmKeyReference> GenerateKeyPairAsync(SigningAlgorithm algorithm, CancellationToken ct)
    {
        // TODO:HOOK:HSM_GENERATE — Phase 8: Replace with actual PKCS#11 C_GenerateKeyPair call
        // In production: open PKCS#11 session, call C_GenerateKeyPair with CKM_EC_KEY_PAIR_GEN or CKM_RSA_PKCS_KEY_PAIR_GEN
        string keyId = $"aws-{Guid.NewGuid():N}"[..24];
        var keyRef = new HsmKeyReference(keyId, HsmProviderType.AwsCloudHsm, algorithm, DateTimeOffset.UtcNow);
        _keyRefs[keyId] = keyRef;

        _logger.LogInformation(
            "AWS CloudHSM: Generated {Algorithm} key {KeyId} in cluster {ClusterId}",
            algorithm, keyId, _options.ClusterId);

        return Task.FromResult(keyRef);
    }

    /// <inheritdoc />
    public Task<byte[]> SignAsync(string keyId, byte[] data, SigningAlgorithm algorithm, CancellationToken ct)
    {
        ValidateKey(keyId);
        // TODO:HOOK:HSM_SIGN — Phase 8: Replace with PKCS#11 C_Sign call
        // In production: open session, call C_SignInit + C_Sign with the HSM key handle
        _logger.LogDebug("AWS CloudHSM: Signing with key {KeyId}", keyId);

        throw new NotSupportedException(
            "AWS CloudHSM signing requires the CloudHSM Client SDK. " +
            "Configure PKCS#11 library path and cluster connection.");
    }

    /// <inheritdoc />
    public Task<bool> VerifyAsync(string keyId, byte[] data, byte[] signature, SigningAlgorithm algorithm, CancellationToken ct)
    {
        ValidateKey(keyId);
        // TODO:HOOK:HSM_VERIFY — Phase 8: Replace with PKCS#11 C_Verify call
        _logger.LogDebug("AWS CloudHSM: Verifying with key {KeyId}", keyId);

        throw new NotSupportedException(
            "AWS CloudHSM verification requires the CloudHSM Client SDK.");
    }

    /// <inheritdoc />
    public Task<byte[]> EncryptAsync(string keyId, byte[] plaintext, CancellationToken ct)
    {
        ValidateKey(keyId);
        // TODO:HOOK:HSM_ENCRYPT — Phase 8: Replace with PKCS#11 C_Encrypt call
        throw new NotSupportedException(
            "AWS CloudHSM encryption requires the CloudHSM Client SDK.");
    }

    /// <inheritdoc />
    public Task<byte[]> DecryptAsync(string keyId, byte[] ciphertext, CancellationToken ct)
    {
        ValidateKey(keyId);
        // TODO:HOOK:HSM_DECRYPT — Phase 8: Replace with PKCS#11 C_Decrypt call
        throw new NotSupportedException(
            "AWS CloudHSM decryption requires the CloudHSM Client SDK.");
    }

    /// <inheritdoc />
    public Task<string> GetPublicKeyAsync(string keyId, CancellationToken ct)
    {
        ValidateKey(keyId);
        // TODO:HOOK:HSM_GET_PUBLIC — Phase 8: Replace with PKCS#11 C_GetAttributeValue
        throw new NotSupportedException(
            "AWS CloudHSM public key export requires the CloudHSM Client SDK.");
    }

    /// <inheritdoc />
    public Task DestroyKeyAsync(string keyId, CancellationToken ct)
    {
        ValidateKey(keyId);
        // TODO:HOOK:HSM_DESTROY — Phase 8: Replace with PKCS#11 C_DestroyObject call
        _keyRefs.TryRemove(keyId, out _);
        _logger.LogInformation("AWS CloudHSM: Destroyed key {KeyId}", keyId);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<HsmKeyReference>> ListKeysAsync(CancellationToken ct)
    {
        IReadOnlyList<HsmKeyReference> refs = _keyRefs.Values.ToList();
        return Task.FromResult(refs);
    }

    /// <inheritdoc />
    public Task<bool> IsHealthyAsync(CancellationToken ct)
    {
        // TODO:HOOK:HSM_HEALTH — Phase 8: Replace with actual PKCS#11 session open/close test
        bool healthy = !string.IsNullOrEmpty(_options.ClusterId) &&
                       !string.IsNullOrEmpty(_options.HsmIpAddress);
        return Task.FromResult(healthy);
    }

    private void ValidateKey(string keyId)
    {
        if (!_keyRefs.ContainsKey(keyId))
            throw new KeyNotFoundException($"Key {keyId} not found in AWS CloudHSM.");
    }
}
