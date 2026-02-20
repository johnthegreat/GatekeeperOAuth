using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Crypto;

/// <summary>
/// Manages cryptographic signing keys — generation, rotation, JWKS, encryption at rest.
/// ES256 (ECDSA P-256) is the primary algorithm; RS256 (RSA 2048) for backward compatibility.
/// </summary>
public sealed class KeyManager : IKeyManager
{
    private readonly GatekeeperDbContext _db;
    private readonly IKeyEncryptionService _encryption;
    private readonly int _keyRotationDays;
    private readonly ILogger<KeyManager> _logger;

    /// <summary>
    /// Initializes a new KeyManager.
    /// </summary>
    /// <param name="db">EF Core DbContext for key persistence.</param>
    /// <param name="encryption">Service for encrypting/decrypting private key material.</param>
    /// <param name="keyRotationDays">Number of days before a key expires (default 90).</param>
    /// <param name="logger">Structured logger.</param>
    public KeyManager(
        GatekeeperDbContext db,
        IKeyEncryptionService encryption,
        int keyRotationDays,
        ILogger<KeyManager> logger)
    {
        _db = db;
        _encryption = encryption;
        _keyRotationDays = keyRotationDays > 0 ? keyRotationDays : 90;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<SigningKey> GetActiveSigningKeyAsync(
        SigningAlgorithm algorithm, CancellationToken ct)
    {
        SigningKey? key = await _db.SigningKeys
            .Where(k => k.Algorithm == algorithm && k.Status == SigningKeyStatus.Active)
            .FirstOrDefaultAsync(ct);

        if (key is not null)
            return key;

        _logger.LogWarning(
            "No active {Algorithm} signing key found — generating a new key",
            algorithm);

        return await GenerateAndSaveKeyAsync(algorithm, ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<SigningKey>> GetAllActiveKeysAsync(CancellationToken ct)
    {
        return await _db.SigningKeys
            .Where(k => k.Status != SigningKeyStatus.Revoked)
            .OrderByDescending(k => k.ActivatedAt)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<SigningKey> RotateKeyAsync(
        SigningAlgorithm algorithm, CancellationToken ct)
    {
        SigningKey? currentKey = await _db.SigningKeys
            .Where(k => k.Algorithm == algorithm && k.Status == SigningKeyStatus.Active)
            .FirstOrDefaultAsync(ct);

        if (currentKey is not null)
        {
            currentKey.Status = SigningKeyStatus.Rotated;
            currentKey.RotatedAt = DateTimeOffset.UtcNow;

            _logger.LogInformation(
                "Rotated {Algorithm} signing key {KeyId} to status Rotated",
                algorithm, currentKey.KeyId);
        }

        SigningKey newKey = GenerateKey(algorithm);
        _db.SigningKeys.Add(newKey);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Generated new {Algorithm} signing key {KeyId} (expires {ExpiresAt})",
            algorithm, newKey.KeyId, newKey.ExpiresAt);

        return newKey;
    }

    /// <inheritdoc />
    public async Task RevokeKeyAsync(Guid keyId, CancellationToken ct)
    {
        SigningKey key = await _db.SigningKeys.FindAsync([keyId], ct)
            ?? throw new InvalidOperationException($"Signing key {keyId} not found.");

        if (key.Status == SigningKeyStatus.Revoked)
            return;

        key.Status = SigningKeyStatus.Revoked;
        key.RevokedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Revoked {Algorithm} signing key {KeyId}",
            key.Algorithm, key.KeyId);
    }

    /// <inheritdoc />
    public async Task<string> GetJwksJsonAsync(CancellationToken ct)
    {
        IReadOnlyList<SigningKey> keys = await GetAllActiveKeysAsync(ct);

        var keysArray = new JsonArray();
        foreach (SigningKey key in keys)
        {
            JsonNode? jwkNode = JsonNode.Parse(key.PublicKey);
            if (jwkNode is not null)
                keysArray.Add(jwkNode);
        }

        var jwks = new JsonObject { ["keys"] = keysArray };
        return jwks.ToJsonString();
    }

    // ── Private helpers ────────────────────────────────────────────

    private async Task<SigningKey> GenerateAndSaveKeyAsync(
        SigningAlgorithm algorithm, CancellationToken ct)
    {
        SigningKey newKey = GenerateKey(algorithm);
        _db.SigningKeys.Add(newKey);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Generated new {Algorithm} signing key {KeyId} (expires {ExpiresAt})",
            algorithm, newKey.KeyId, newKey.ExpiresAt);

        return newKey;
    }

    private SigningKey GenerateKey(SigningAlgorithm algorithm)
    {
        string kid = GenerateKeyId(algorithm);
        string publicKeyJwk;
        byte[] privateKeyPkcs8;

        switch (algorithm)
        {
            case SigningAlgorithm.ES256:
                (publicKeyJwk, privateKeyPkcs8) = GenerateEs256Key(kid);
                break;

            case SigningAlgorithm.RS256:
                (publicKeyJwk, privateKeyPkcs8) = GenerateRs256Key(kid);
                break;

            default:
                throw new ArgumentOutOfRangeException(
                    nameof(algorithm), algorithm, "Unsupported signing algorithm.");
        }

        string encryptedPrivateKey = _encryption.Encrypt(privateKeyPkcs8);

        // Securely clear plaintext key material from memory.
        CryptographicOperations.ZeroMemory(privateKeyPkcs8);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        return new SigningKey
        {
            Id = Guid.NewGuid(),
            KeyId = kid,
            Algorithm = algorithm,
            PublicKey = publicKeyJwk,
            EncryptedPrivateKey = encryptedPrivateKey,
            Status = SigningKeyStatus.Active,
            ActivatedAt = now,
            ExpiresAt = now.AddDays(_keyRotationDays),
            CreatedAt = now
        };
    }

    private static (string PublicKeyJwk, byte[] PrivateKeyPkcs8) GenerateEs256Key(string kid)
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        ECParameters ecParams = ecdsa.ExportParameters(includePrivateParameters: false);
        var jwk = new JsonObject
        {
            ["kty"] = "EC",
            ["use"] = "sig",
            ["alg"] = "ES256",
            ["kid"] = kid,
            ["crv"] = "P-256",
            ["x"] = Base64UrlHelper.Encode(ecParams.Q.X!),
            ["y"] = Base64UrlHelper.Encode(ecParams.Q.Y!)
        };

        return (jwk.ToJsonString(), ecdsa.ExportPkcs8PrivateKey());
    }

    private static (string PublicKeyJwk, byte[] PrivateKeyPkcs8) GenerateRs256Key(string kid)
    {
        using RSA rsa = RSA.Create(2048);

        RSAParameters rsaParams = rsa.ExportParameters(includePrivateParameters: false);
        var jwk = new JsonObject
        {
            ["kty"] = "RSA",
            ["use"] = "sig",
            ["alg"] = "RS256",
            ["kid"] = kid,
            ["n"] = Base64UrlHelper.Encode(rsaParams.Modulus!),
            ["e"] = Base64UrlHelper.Encode(rsaParams.Exponent!)
        };

        return (jwk.ToJsonString(), rsa.ExportPkcs8PrivateKey());
    }

    private static string GenerateKeyId(SigningAlgorithm algorithm)
    {
        string prefix = algorithm switch
        {
            SigningAlgorithm.ES256 => "es",
            SigningAlgorithm.RS256 => "rs",
            _ => "key"
        };

        // 12 random hex chars for uniqueness (48 bits of entropy).
        Span<byte> randomBytes = stackalloc byte[6];
        RandomNumberGenerator.Fill(randomBytes);
        return $"{prefix}-{Convert.ToHexString(randomBytes).ToLowerInvariant()}";
    }
}
