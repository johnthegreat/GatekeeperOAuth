using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Crypto;

/// <summary>
/// Software-only HSM provider. Stores keys in memory — used as a fallback
/// when no hardware HSM is configured, and for testing.
/// </summary>
public sealed class SoftwareHsmProvider : IHsmProvider
{
    private readonly ConcurrentDictionary<string, SoftwareKey> _keys = new();
    private readonly ILogger<SoftwareHsmProvider> _logger;

    public SoftwareHsmProvider(ILogger<SoftwareHsmProvider> logger)
    {
        _logger = logger;
    }

    /// <inheritdoc />
    public HsmProviderType ProviderType => HsmProviderType.Software;

    /// <inheritdoc />
    public Task<HsmKeyReference> GenerateKeyPairAsync(SigningAlgorithm algorithm, CancellationToken ct)
    {
        string keyId = $"sw-{Guid.NewGuid():N}"[..20];
        byte[] privateKey;
        string publicKeyJwk;

        switch (algorithm)
        {
            case SigningAlgorithm.ES256:
            {
                using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                privateKey = ecdsa.ExportPkcs8PrivateKey();
                ECParameters ecParams = ecdsa.ExportParameters(false);
                publicKeyJwk = new JsonObject
                {
                    ["kty"] = "EC", ["use"] = "sig", ["alg"] = "ES256",
                    ["kid"] = keyId, ["crv"] = "P-256",
                    ["x"] = Base64UrlHelper.Encode(ecParams.Q.X!),
                    ["y"] = Base64UrlHelper.Encode(ecParams.Q.Y!)
                }.ToJsonString();
                break;
            }
            case SigningAlgorithm.RS256:
            {
                using RSA rsa = RSA.Create(2048);
                privateKey = rsa.ExportPkcs8PrivateKey();
                RSAParameters rsaParams = rsa.ExportParameters(false);
                publicKeyJwk = new JsonObject
                {
                    ["kty"] = "RSA", ["use"] = "sig", ["alg"] = "RS256",
                    ["kid"] = keyId,
                    ["n"] = Base64UrlHelper.Encode(rsaParams.Modulus!),
                    ["e"] = Base64UrlHelper.Encode(rsaParams.Exponent!)
                }.ToJsonString();
                break;
            }
            default:
                throw new ArgumentOutOfRangeException(nameof(algorithm));
        }

        var key = new SoftwareKey(keyId, algorithm, privateKey, publicKeyJwk, DateTimeOffset.UtcNow);
        _keys[keyId] = key;

        _logger.LogInformation("Software HSM: Generated {Algorithm} key {KeyId}", algorithm, keyId);

        return Task.FromResult(new HsmKeyReference(keyId, HsmProviderType.Software, algorithm, key.CreatedAt));
    }

    /// <inheritdoc />
    public Task<byte[]> SignAsync(string keyId, byte[] data, SigningAlgorithm algorithm, CancellationToken ct)
    {
        SoftwareKey key = GetKey(keyId);

        byte[] signature = algorithm switch
        {
            SigningAlgorithm.ES256 => SignWithEcdsa(key.PrivateKey, data),
            SigningAlgorithm.RS256 => SignWithRsa(key.PrivateKey, data),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
        };

        return Task.FromResult(signature);
    }

    /// <inheritdoc />
    public Task<bool> VerifyAsync(string keyId, byte[] data, byte[] signature, SigningAlgorithm algorithm, CancellationToken ct)
    {
        SoftwareKey key = GetKey(keyId);

        bool valid = algorithm switch
        {
            SigningAlgorithm.ES256 => VerifyWithEcdsa(key.PrivateKey, data, signature),
            SigningAlgorithm.RS256 => VerifyWithRsa(key.PrivateKey, data, signature),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
        };

        return Task.FromResult(valid);
    }

    /// <inheritdoc />
    public Task<byte[]> EncryptAsync(string keyId, byte[] plaintext, CancellationToken ct)
    {
        SoftwareKey key = GetKey(keyId);
        if (key.Algorithm != SigningAlgorithm.RS256)
            throw new InvalidOperationException("Encryption is only supported with RSA keys.");

        using RSA rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(key.PrivateKey, out _);
        return Task.FromResult(rsa.Encrypt(plaintext, RSAEncryptionPadding.OaepSHA256));
    }

    /// <inheritdoc />
    public Task<byte[]> DecryptAsync(string keyId, byte[] ciphertext, CancellationToken ct)
    {
        SoftwareKey key = GetKey(keyId);
        if (key.Algorithm != SigningAlgorithm.RS256)
            throw new InvalidOperationException("Decryption is only supported with RSA keys.");

        using RSA rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(key.PrivateKey, out _);
        return Task.FromResult(rsa.Decrypt(ciphertext, RSAEncryptionPadding.OaepSHA256));
    }

    /// <inheritdoc />
    public Task<string> GetPublicKeyAsync(string keyId, CancellationToken ct)
    {
        SoftwareKey key = GetKey(keyId);
        return Task.FromResult(key.PublicKeyJwk);
    }

    /// <inheritdoc />
    public Task DestroyKeyAsync(string keyId, CancellationToken ct)
    {
        if (_keys.TryRemove(keyId, out SoftwareKey? key))
        {
            CryptographicOperations.ZeroMemory(key.PrivateKey);
            _logger.LogInformation("Software HSM: Destroyed key {KeyId}", keyId);
        }
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<HsmKeyReference>> ListKeysAsync(CancellationToken ct)
    {
        IReadOnlyList<HsmKeyReference> refs = _keys.Values
            .Select(k => new HsmKeyReference(k.KeyId, HsmProviderType.Software, k.Algorithm, k.CreatedAt))
            .ToList();
        return Task.FromResult(refs);
    }

    /// <inheritdoc />
    public Task<bool> IsHealthyAsync(CancellationToken ct) => Task.FromResult(true);

    // ── Private ─────────────────────────────────────────────────────

    private SoftwareKey GetKey(string keyId)
    {
        if (!_keys.TryGetValue(keyId, out SoftwareKey? key))
            throw new KeyNotFoundException($"Key {keyId} not found in software HSM store.");
        return key;
    }

    private static byte[] SignWithEcdsa(byte[] pkcs8, byte[] data)
    {
        using ECDsa ecdsa = ECDsa.Create();
        ecdsa.ImportPkcs8PrivateKey(pkcs8, out _);
        return ecdsa.SignData(data, HashAlgorithmName.SHA256);
    }

    private static bool VerifyWithEcdsa(byte[] pkcs8, byte[] data, byte[] signature)
    {
        using ECDsa ecdsa = ECDsa.Create();
        ecdsa.ImportPkcs8PrivateKey(pkcs8, out _);
        return ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256);
    }

    private static byte[] SignWithRsa(byte[] pkcs8, byte[] data)
    {
        using RSA rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(pkcs8, out _);
        return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    private static bool VerifyWithRsa(byte[] pkcs8, byte[] data, byte[] signature)
    {
        using RSA rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(pkcs8, out _);
        return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    private sealed record SoftwareKey(
        string KeyId, SigningAlgorithm Algorithm,
        byte[] PrivateKey, string PublicKeyJwk, DateTimeOffset CreatedAt);
}
