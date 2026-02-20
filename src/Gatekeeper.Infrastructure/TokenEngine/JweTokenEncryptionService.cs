using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Encrypts signed JWT tokens into JWE (JSON Web Encryption) format per RFC 7516.
/// Supports nested JWTs (JWS inside JWE) with <c>cty: "JWT"</c> header per RFC 7519 Section 5.2.
/// </summary>
public sealed class JweTokenEncryptionService : ITokenEncryptionService
{
    private readonly GatekeeperDbContext _db;
    private readonly IKeyEncryptionService _keyEncryption;
    private readonly IEventPublisher _eventPublisher;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly JweEncryptionServiceOptions _options;
    private readonly ILogger<JweTokenEncryptionService> _logger;

    /// <summary>
    /// Supported key management algorithms and their corresponding
    /// <see cref="SecurityAlgorithms"/> constants.
    /// </summary>
    private static readonly Dictionary<string, string> KeyManagementAlgorithmMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["RSA-OAEP"] = SecurityAlgorithms.RsaOAEP,
        ["RSA-OAEP-256"] = SecurityAlgorithms.RsaOaepKeyWrap,
        ["ECDH-ES"] = SecurityAlgorithms.EcdhEs,
        ["ECDH-ES+A128KW"] = SecurityAlgorithms.EcdhEsA128kw,
        ["ECDH-ES+A256KW"] = SecurityAlgorithms.EcdhEsA256kw,
        ["A128KW"] = SecurityAlgorithms.Aes128KW,
        ["A256KW"] = SecurityAlgorithms.Aes256KW
    };

    /// <summary>
    /// Supported content encryption algorithms and their corresponding
    /// <see cref="SecurityAlgorithms"/> constants.
    /// </summary>
    private static readonly Dictionary<string, string> ContentEncryptionAlgorithmMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["A128CBC-HS256"] = SecurityAlgorithms.Aes128CbcHmacSha256,
        ["A256CBC-HS512"] = SecurityAlgorithms.Aes256CbcHmacSha512,
        ["A128GCM"] = SecurityAlgorithms.Aes128Gcm,
        ["A256GCM"] = SecurityAlgorithms.Aes256Gcm
    };

    /// <summary>
    /// Initializes a new instance of <see cref="JweTokenEncryptionService"/>.
    /// </summary>
    /// <param name="db">Database context for client and encryption key lookups.</param>
    /// <param name="keyEncryption">Encrypts/decrypts private key material at rest.</param>
    /// <param name="eventPublisher">Publishes domain events for audit logging.</param>
    /// <param name="httpClientFactory">Factory for creating HTTP clients (used for JWKS URI fetching).</param>
    /// <param name="options">Server-level JWE configuration (mapped from <c>JweOptions</c> at DI registration).</param>
    /// <param name="logger">Structured logger.</param>
    public JweTokenEncryptionService(
        GatekeeperDbContext db,
        IKeyEncryptionService keyEncryption,
        IEventPublisher eventPublisher,
        IHttpClientFactory httpClientFactory,
        IOptions<JweEncryptionServiceOptions> options,
        ILogger<JweTokenEncryptionService> logger)
    {
        _db = db;
        _keyEncryption = keyEncryption;
        _eventPublisher = eventPublisher;
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<string> EncryptTokenAsync(
        string signedJwt, Guid clientId, TokenEncryptionPurpose purpose, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(signedJwt);

        if (!_options.Enabled)
        {
            _logger.LogDebug("JWE encryption is disabled server-wide; returning original JWS");
            return signedJwt;
        }

        // Look up the client and its JWE configuration.
        Client? client = await _db.Clients
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.Id == clientId, ct);

        if (client is null)
        {
            _logger.LogWarning("Client {ClientId} not found for JWE encryption", clientId);
            return signedJwt;
        }

        // Determine key management and content encryption algorithms for this purpose.
        (string? algName, string? encName) = ResolveAlgorithmsForPurpose(client, purpose);

        if (algName is null)
        {
            _logger.LogDebug(
                "No JWE encryption configured for client {ClientId}, purpose {Purpose}; returning original JWS",
                client.ClientId, purpose);
            return signedJwt;
        }

        // Validate algorithms against server-allowed list.
        if (!_options.AllowedAlgorithms.Contains(algName, StringComparer.OrdinalIgnoreCase))
        {
            _logger.LogWarning(
                "Key management algorithm {Algorithm} is not in the server-allowed list for client {ClientId}",
                algName, client.ClientId);
            throw new InvalidOperationException(
                $"Key management algorithm '{algName}' is not allowed by server configuration.");
        }

        // Default content encryption if not specified.
        string effectiveEnc = encName ?? _options.DefaultContentEncryption;

        if (!_options.AllowedContentEncryptions.Contains(effectiveEnc, StringComparer.OrdinalIgnoreCase))
        {
            _logger.LogWarning(
                "Content encryption algorithm {Algorithm} is not in the server-allowed list for client {ClientId}",
                effectiveEnc, client.ClientId);
            throw new InvalidOperationException(
                $"Content encryption algorithm '{effectiveEnc}' is not allowed by server configuration.");
        }

        // Map OIDC algorithm names to Microsoft.IdentityModel constants.
        if (!KeyManagementAlgorithmMap.TryGetValue(algName, out string? msAlg))
        {
            throw new InvalidOperationException($"Unsupported key management algorithm: '{algName}'.");
        }

        if (!ContentEncryptionAlgorithmMap.TryGetValue(effectiveEnc, out string? msEnc))
        {
            throw new InvalidOperationException($"Unsupported content encryption algorithm: '{effectiveEnc}'.");
        }

        // Resolve the client's encryption public key.
        SecurityKey encryptionKey = await ResolveClientEncryptionKeyAsync(client, algName, ct);

        // Create JWE with nested JWT.
        string jwe = CreateNestedJwe(signedJwt, encryptionKey, msAlg, msEnc);

        // Publish TokenEncrypted event.
        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.TokenEncrypted,
            TenantId: client.TenantId,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "Client",
            TargetId: client.ClientId,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["purpose"] = purpose.ToString(),
                ["alg"] = algName,
                ["enc"] = effectiveEnc
            }), ct);

        _logger.LogInformation(
            "Encrypted token for client {ClientId}, purpose {Purpose}, alg {Alg}, enc {Enc}",
            client.ClientId, purpose, algName, effectiveEnc);

        return jwe;
    }

    /// <inheritdoc />
    public async Task<EncryptionKey> CreateEncryptionKeyAsync(string algorithm, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(algorithm);

        (byte[] privateKeyBytes, JsonWebKey publicJwk) = GenerateKeyPair(algorithm);

        try
        {
            string kid = GenerateKeyId();
            publicJwk.KeyId = kid;

            string encryptedPrivateKey = _keyEncryption.Encrypt(privateKeyBytes);
            string publicKeyJson = JsonSerializer.Serialize(publicJwk,
                new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });

            var encryptionKey = new EncryptionKey
            {
                Id = Guid.NewGuid(),
                TenantId = Guid.Empty, // Global key; tenant resolution handled upstream.
                Algorithm = algorithm,
                KeyId = kid,
                EncryptedPrivateKey = encryptedPrivateKey,
                PublicKey = publicKeyJson,
                IsActive = true,
                CreatedAt = DateTimeOffset.UtcNow
            };

            _db.Set<EncryptionKey>().Add(encryptionKey);
            await _db.SaveChangesAsync(ct);

            await _eventPublisher.PublishAsync(new DomainEvent(
                Id: Guid.NewGuid(),
                EventType: EventType.EncryptionKeyCreated,
                TenantId: null,
                ActorType: ActorType.System,
                ActorId: null,
                TargetType: "EncryptionKey",
                TargetId: kid,
                Timestamp: DateTimeOffset.UtcNow,
                CorrelationId: null,
                Data: new Dictionary<string, object>
                {
                    ["algorithm"] = algorithm,
                    ["kid"] = kid
                }), ct);

            _logger.LogInformation(
                "Created encryption key {Kid} for algorithm {Algorithm}", kid, algorithm);

            return encryptionKey;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKeyBytes);
        }
    }

    /// <inheritdoc />
    public async Task<EncryptionKey?> GetActiveKeyAsync(string algorithm, CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(algorithm);

        return await _db.Set<EncryptionKey>()
            .AsNoTracking()
            .Where(ek => ek.Algorithm == algorithm && ek.IsActive)
            .OrderByDescending(ek => ek.CreatedAt)
            .FirstOrDefaultAsync(ct);
    }

    /// <inheritdoc />
    public async Task RotateKeysAsync(CancellationToken ct = default)
    {
        // Find all active keys grouped by algorithm.
        List<EncryptionKey> activeKeys = await _db.Set<EncryptionKey>()
            .Where(ek => ek.IsActive)
            .ToListAsync(ct);

        IEnumerable<string> distinctAlgorithms = activeKeys.Select(k => k.Algorithm).Distinct();

        foreach (string algorithm in distinctAlgorithms)
        {
            // Mark existing active keys as rotated.
            List<EncryptionKey> keysToRotate = activeKeys
                .Where(k => k.Algorithm == algorithm)
                .ToList();

            foreach (EncryptionKey key in keysToRotate)
            {
                key.IsActive = false;
                key.RotatedAt = DateTimeOffset.UtcNow;
            }

            // Create new active key for this algorithm.
            (byte[] privateKeyBytes, JsonWebKey publicJwk) = GenerateKeyPair(algorithm);

            try
            {
                string kid = GenerateKeyId();
                publicJwk.KeyId = kid;

                string encryptedPrivateKey = _keyEncryption.Encrypt(privateKeyBytes);
                string publicKeyJson = JsonSerializer.Serialize(publicJwk,
                    new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });

                var newKey = new EncryptionKey
                {
                    Id = Guid.NewGuid(),
                    TenantId = Guid.Empty,
                    Algorithm = algorithm,
                    KeyId = kid,
                    EncryptedPrivateKey = encryptedPrivateKey,
                    PublicKey = publicKeyJson,
                    IsActive = true,
                    CreatedAt = DateTimeOffset.UtcNow
                };

                _db.Set<EncryptionKey>().Add(newKey);

                _logger.LogInformation(
                    "Rotated encryption keys for algorithm {Algorithm}: new kid {Kid}, rotated {Count} old keys",
                    algorithm, kid, keysToRotate.Count);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privateKeyBytes);
            }
        }

        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.EncryptionKeyRotated,
            TenantId: null,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "EncryptionKey",
            TargetId: null,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["algorithms_rotated"] = string.Join(", ", distinctAlgorithms)
            }), ct);
    }

    // ── Private helpers ────────────────────────────────────────────

    /// <summary>
    /// Resolves the key management and content encryption algorithm names for a given
    /// client and token encryption purpose. Returns (null, null) if no encryption is configured.
    /// </summary>
    private static (string? Alg, string? Enc) ResolveAlgorithmsForPurpose(
        Client client, TokenEncryptionPurpose purpose)
    {
        // TODO:HOOK:PRE_TOKEN_ENCRYPTION — Phase 5: Allow custom logic before selecting encryption algorithms.

        // JWE configuration is stored as JSON in the client's Jwks field (as a JweClientOptions section).
        // For now, we parse from the client's Jwks field which may contain a "jwe" property.
        // In Phase 5 integration, dedicated client fields will be added.
        JweClientConfig? config = TryParseJweConfig(client);

        if (config is null)
            return (null, null);

        return purpose switch
        {
            TokenEncryptionPurpose.IdToken =>
                (config.IdTokenEncryptedResponseAlg, config.IdTokenEncryptedResponseEnc),
            TokenEncryptionPurpose.AccessToken =>
                (config.AccessTokenEncryptedResponseAlg, config.AccessTokenEncryptedResponseEnc),
            TokenEncryptionPurpose.UserinfoResponse =>
                (config.UserinfoEncryptedResponseAlg, config.UserinfoEncryptedResponseEnc),
            TokenEncryptionPurpose.RequestObject =>
                (config.RequestObjectEncryptionAlg, config.RequestObjectEncryptionEnc),
            _ => (null, null)
        };
    }

    /// <summary>
    /// Attempts to parse JWE configuration from the client's Jwks field.
    /// The Jwks field may contain a JSON object with a "jwe" property holding the JWE configuration.
    /// </summary>
    private static JweClientConfig? TryParseJweConfig(Client client)
    {
        if (string.IsNullOrWhiteSpace(client.Jwks))
            return null;

        try
        {
            using JsonDocument doc = JsonDocument.Parse(client.Jwks);

            if (doc.RootElement.TryGetProperty("jwe", out JsonElement jweElement))
            {
                return JsonSerializer.Deserialize<JweClientConfig>(jweElement.GetRawText(),
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            }

            return null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// Resolves the client's encryption public key from configured sources.
    /// Priority: EncryptionJwksUri > EncryptionJwks (inline) > client's Jwks field keys.
    /// </summary>
    private async Task<SecurityKey> ResolveClientEncryptionKeyAsync(
        Client client, string algorithm, CancellationToken ct)
    {
        JweClientConfig? config = TryParseJweConfig(client);

        // 1. Try JWKS URI.
        if (config?.EncryptionJwksUri is not null)
        {
            SecurityKey? key = await FetchKeyFromJwksUriAsync(config.EncryptionJwksUri, algorithm, ct);
            if (key is not null)
                return key;
        }

        // 2. Try inline encryption JWKS.
        if (config?.EncryptionJwks is not null)
        {
            SecurityKey? key = ResolveKeyFromJwks(config.EncryptionJwks, algorithm);
            if (key is not null)
                return key;
        }

        // 3. Fall back to client's Jwks field (authentication keys that may also serve for encryption).
        if (!string.IsNullOrWhiteSpace(client.Jwks))
        {
            SecurityKey? key = ResolveKeyFromJwksDocument(client.Jwks, algorithm);
            if (key is not null)
                return key;
        }

        throw new InvalidOperationException(
            $"No suitable encryption key found for client '{client.ClientId}' with algorithm '{algorithm}'. " +
            "Configure EncryptionJwksUri, EncryptionJwks, or a compatible key in the client's JWKS.");
    }

    /// <summary>
    /// Fetches a JWKS from a remote URI and extracts a key suitable for the given algorithm.
    /// </summary>
    private async Task<SecurityKey?> FetchKeyFromJwksUriAsync(
        string jwksUri, string algorithm, CancellationToken ct)
    {
        try
        {
            HttpClient httpClient = _httpClientFactory.CreateClient("JweJwksFetch");
            string jwksJson = await httpClient.GetStringAsync(jwksUri, ct);
            return ResolveKeyFromJwks(jwksJson, algorithm);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex,
                "Failed to fetch JWKS from URI {JwksUri} for JWE encryption", jwksUri);
            return null;
        }
    }

    /// <summary>
    /// Resolves a suitable encryption key from a JWKS JSON string.
    /// </summary>
    private SecurityKey? ResolveKeyFromJwks(string jwksJson, string algorithm)
    {
        try
        {
            JsonWebKeySet jwks = new(jwksJson);
            return FindKeyForAlgorithm(jwks, algorithm);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to parse JWKS for JWE encryption key resolution");
            return null;
        }
    }

    /// <summary>
    /// Resolves a suitable encryption key from a JSON document that may contain a "keys" array
    /// (standard JWKS) or just JWE config with embedded keys.
    /// </summary>
    private SecurityKey? ResolveKeyFromJwksDocument(string jwksDocument, string algorithm)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(jwksDocument);

            // If it has a "keys" array, treat as standard JWKS.
            if (doc.RootElement.TryGetProperty("keys", out _))
            {
                JsonWebKeySet jwks = new(jwksDocument);
                return FindKeyForAlgorithm(jwks, algorithm);
            }

            return null;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to resolve encryption key from client JWKS document");
            return null;
        }
    }

    /// <summary>
    /// Finds a key suitable for the given algorithm from a JWKS.
    /// Prefers keys with <c>use: "enc"</c>; falls back to keys without a <c>use</c> claim.
    /// </summary>
    private static SecurityKey? FindKeyForAlgorithm(JsonWebKeySet jwks, string algorithm)
    {
        bool isRsa = algorithm.StartsWith("RSA", StringComparison.OrdinalIgnoreCase);
        bool isEc = algorithm.StartsWith("ECDH", StringComparison.OrdinalIgnoreCase);
        bool isSymmetric = algorithm.StartsWith("A", StringComparison.OrdinalIgnoreCase)
                           && algorithm.EndsWith("KW", StringComparison.OrdinalIgnoreCase);

        // First pass: keys explicitly marked for encryption.
        foreach (JsonWebKey jwk in jwks.Keys)
        {
            if (!string.Equals(jwk.Use, "enc", StringComparison.OrdinalIgnoreCase))
                continue;

            if (IsKeyTypeMatch(jwk, isRsa, isEc, isSymmetric))
                return jwk;
        }

        // Second pass: keys without a "use" claim (can be used for either signing or encryption).
        foreach (JsonWebKey jwk in jwks.Keys)
        {
            if (!string.IsNullOrEmpty(jwk.Use))
                continue;

            if (IsKeyTypeMatch(jwk, isRsa, isEc, isSymmetric))
                return jwk;
        }

        return null;
    }

    /// <summary>
    /// Checks whether a JWK's key type matches the expected type for the algorithm family.
    /// </summary>
    private static bool IsKeyTypeMatch(JsonWebKey jwk, bool isRsa, bool isEc, bool isSymmetric)
    {
        if (isRsa && string.Equals(jwk.Kty, "RSA", StringComparison.OrdinalIgnoreCase))
            return true;
        if (isEc && string.Equals(jwk.Kty, "EC", StringComparison.OrdinalIgnoreCase))
            return true;
        if (isSymmetric && string.Equals(jwk.Kty, "oct", StringComparison.OrdinalIgnoreCase))
            return true;
        return false;
    }

    /// <summary>
    /// Creates a nested JWE: a JWS payload encrypted into a JWE compact serialization
    /// with <c>cty: "JWT"</c> header per RFC 7519 Section 5.2.
    /// Implements manual JWE construction per RFC 7516 to support algorithm combinations
    /// (RSA-OAEP + A256GCM, ECDH-ES + A128CBC-HS256, etc.) that are not natively supported
    /// by the Microsoft.IdentityModel library's <c>EncryptToken</c> method.
    /// </summary>
    private static string CreateNestedJwe(
        string signedJwt, SecurityKey encryptionKey, string keyManagementAlgorithm, string contentEncryptionAlgorithm)
    {
        // Resolve the OIDC algorithm name for the JWE header (reverse lookup from MS constants).
        string algHeader = ResolveOidcAlgName(keyManagementAlgorithm);
        string encHeader = ResolveOidcEncName(contentEncryptionAlgorithm);

        if (algHeader.StartsWith("ECDH-ES", StringComparison.OrdinalIgnoreCase))
        {
            return CreateEcdhEsJwe(signedJwt, encryptionKey, algHeader, encHeader);
        }

        return CreateRsaOaepJwe(signedJwt, encryptionKey, algHeader, encHeader, keyManagementAlgorithm);
    }

    /// <summary>
    /// Creates a JWE using RSA-OAEP key management per RFC 7516 + RFC 7518 Section 4.3.
    /// </summary>
    private static string CreateRsaOaepJwe(
        string signedJwt, SecurityKey encryptionKey, string algHeader, string encHeader, string msAlg)
    {
        RSA rsa = ResolveRsaKey(encryptionKey);

        int cekSizeBytes = GetCekSizeBytes(encHeader);
        byte[] cek = RandomNumberGenerator.GetBytes(cekSizeBytes);

        try
        {
            // Wrap the CEK with RSA-OAEP.
            RSAEncryptionPadding padding = msAlg == SecurityAlgorithms.RsaOaepKeyWrap
                ? RSAEncryptionPadding.OaepSHA256
                : RSAEncryptionPadding.OaepSHA1;
            byte[] wrappedKey = rsa.Encrypt(cek, padding);

            // Build the protected header.
            var header = new Dictionary<string, string>
            {
                ["alg"] = algHeader,
                ["enc"] = encHeader,
                ["cty"] = "JWT"
            };

            if (encryptionKey.KeyId is not null)
            {
                header["kid"] = encryptionKey.KeyId;
            }

            string headerJson = JsonSerializer.Serialize(header);
            string headerB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));
            string wrappedKeyB64 = Base64UrlEncode(wrappedKey);

            return EncryptContentWithHeader(signedJwt, cek, headerB64, wrappedKeyB64, encHeader);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(cek);
        }
    }

    /// <summary>
    /// Creates a JWE using ECDH-ES direct key agreement per RFC 7516 + RFC 7518 Section 4.6.
    /// For direct key agreement (ECDH-ES without key wrapping), the CEK is derived directly
    /// from the shared secret, and the encrypted key is empty.
    /// </summary>
    private static string CreateEcdhEsJwe(
        string signedJwt, SecurityKey encryptionKey, string algHeader, string encHeader)
    {
        ECParameters recipientPublicParams = ResolveEcPublicParameters(encryptionKey);

        // Generate an ephemeral EC key pair for the sender.
        using ECDiffieHellman ephemeralKey = ECDiffieHellman.Create(recipientPublicParams.Curve);
        ECParameters ephemeralPublicParams = ephemeralKey.ExportParameters(false);

        // Derive the shared secret using ECDH.
        using ECDiffieHellman recipientPublicKey = ECDiffieHellman.Create(recipientPublicParams);

        int cekSizeBytes = GetCekSizeBytes(encHeader);
        int cekSizeBits = cekSizeBytes * 8;

        // Derive CEK using Concat KDF per RFC 7518 Section 4.6.2.
        byte[] cek = DeriveKeyWithConcatKdf(
            ephemeralKey, recipientPublicKey.PublicKey, encHeader, cekSizeBits);

        try
        {
            // Build the protected header including the ephemeral public key (epk).
            var header = new Dictionary<string, object>
            {
                ["alg"] = algHeader,
                ["enc"] = encHeader,
                ["cty"] = "JWT",
                ["epk"] = new Dictionary<string, string>
                {
                    ["kty"] = "EC",
                    ["crv"] = GetCurveName(recipientPublicParams.Curve),
                    ["x"] = Base64UrlEncode(ephemeralPublicParams.Q.X!),
                    ["y"] = Base64UrlEncode(ephemeralPublicParams.Q.Y!)
                }
            };

            if (encryptionKey.KeyId is not null)
            {
                header["kid"] = encryptionKey.KeyId;
            }

            string headerJson = JsonSerializer.Serialize(header);
            string headerB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));

            // For direct key agreement, the encrypted key is empty.
            string wrappedKeyB64 = "";

            return EncryptContentWithHeader(signedJwt, cek, headerB64, wrappedKeyB64, encHeader);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(cek);
        }
    }

    /// <summary>
    /// Encrypts the plaintext and assembles the JWE compact serialization string.
    /// </summary>
    private static string EncryptContentWithHeader(
        string plaintext, byte[] cek, string headerB64, string wrappedKeyB64, string encHeader)
    {
        byte[] plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
        byte[] aad = Encoding.ASCII.GetBytes(headerB64);

        if (encHeader is "A128GCM" or "A256GCM")
        {
            return EncryptWithAesGcm(plaintextBytes, cek, aad, headerB64, wrappedKeyB64);
        }

        if (encHeader is "A128CBC-HS256" or "A256CBC-HS512")
        {
            return EncryptWithAesCbcHmac(plaintextBytes, cek, aad, headerB64, wrappedKeyB64, encHeader);
        }

        throw new InvalidOperationException($"Unsupported content encryption algorithm: '{encHeader}'.");
    }

    /// <summary>
    /// Encrypts using AES-GCM per RFC 7518 Section 5.3.
    /// </summary>
    private static string EncryptWithAesGcm(
        byte[] plaintext, byte[] cek, byte[] aad, string headerB64, string wrappedKeyB64)
    {
        byte[] iv = RandomNumberGenerator.GetBytes(12); // 96-bit IV for AES-GCM
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16]; // 128-bit tag

        using AesGcm aesGcm = new(cek, 16);
        aesGcm.Encrypt(iv, plaintext, ciphertext, tag, aad);

        string ivB64 = Base64UrlEncode(iv);
        string ciphertextB64 = Base64UrlEncode(ciphertext);
        string tagB64 = Base64UrlEncode(tag);

        return $"{headerB64}.{wrappedKeyB64}.{ivB64}.{ciphertextB64}.{tagB64}";
    }

    /// <summary>
    /// Encrypts using AES-CBC-HMAC-SHA2 per RFC 7518 Section 5.2.
    /// </summary>
    private static string EncryptWithAesCbcHmac(
        byte[] plaintext, byte[] cek, byte[] aad, string headerB64, string wrappedKeyB64, string encHeader)
    {
        // Split the CEK into MAC key and encryption key per RFC 7518 Section 5.2.1.
        int halfLen = cek.Length / 2;
        byte[] macKey = cek[..halfLen];
        byte[] encKey = cek[halfLen..];

        // Generate a random 128-bit IV.
        byte[] iv = RandomNumberGenerator.GetBytes(16);

        // Encrypt with AES-CBC using PKCS7 padding.
        byte[] ciphertext;
        using (Aes aes = Aes.Create())
        {
            aes.Key = encKey;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using ICryptoTransform encryptor = aes.CreateEncryptor();
            ciphertext = encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
        }

        // Compute the authentication tag per RFC 7518 Section 5.2.2.1.
        // AL = length of AAD in bits, as a 64-bit big-endian integer.
        byte[] al = new byte[8];
        BinaryPrimitives.WriteInt64BigEndian(al, (long)aad.Length * 8);

        // HMAC input: AAD || IV || Ciphertext || AL
        int hmacInputLen = aad.Length + iv.Length + ciphertext.Length + al.Length;
        byte[] hmacInput = new byte[hmacInputLen];
        int offset = 0;
        Buffer.BlockCopy(aad, 0, hmacInput, offset, aad.Length); offset += aad.Length;
        Buffer.BlockCopy(iv, 0, hmacInput, offset, iv.Length); offset += iv.Length;
        Buffer.BlockCopy(ciphertext, 0, hmacInput, offset, ciphertext.Length); offset += ciphertext.Length;
        Buffer.BlockCopy(al, 0, hmacInput, offset, al.Length);

        byte[] fullTag;
        HashAlgorithmName hashAlg = encHeader == "A128CBC-HS256"
            ? HashAlgorithmName.SHA256
            : HashAlgorithmName.SHA512;

        using (HMAC hmac = hashAlg == HashAlgorithmName.SHA256
                   ? new HMACSHA256(macKey)
                   : new HMACSHA512(macKey))
        {
            fullTag = hmac.ComputeHash(hmacInput);
        }

        // Truncate the tag to the first half per RFC 7518 Section 5.2.2.1.
        int tagLen = fullTag.Length / 2;
        byte[] tag = fullTag[..tagLen];

        string ivB64 = Base64UrlEncode(iv);
        string ciphertextB64 = Base64UrlEncode(ciphertext);
        string tagB64 = Base64UrlEncode(tag);

        return $"{headerB64}.{wrappedKeyB64}.{ivB64}.{ciphertextB64}.{tagB64}";
    }

    /// <summary>
    /// Derives a content encryption key using Concat KDF per NIST SP 800-56A
    /// and RFC 7518 Section 4.6.2.
    /// </summary>
    private static byte[] DeriveKeyWithConcatKdf(
        ECDiffieHellman privateKey, ECDiffieHellmanPublicKey publicKey,
        string algorithmId, int keyDataLenBits)
    {
        // Compute the shared secret Z using ECDH.
        byte[] sharedSecret = privateKey.DeriveRawSecretAgreement(publicKey);

        try
        {
            // Concat KDF: keying material = SHA-256(counter || Z || otherInfo)
            // otherInfo per RFC 7518 Section 4.6.2:
            //   AlgorithmID || PartyUInfo || PartyVInfo || SuppPubInfo
            // For direct key agreement, AlgorithmID = enc algorithm name.
            // PartyUInfo and PartyVInfo are empty (length-prefixed as 0).
            // SuppPubInfo = keyDataLen in bits as 32-bit big-endian.

            byte[] algorithmIdBytes = Encoding.ASCII.GetBytes(algorithmId);
            byte[] algIdLenPrefix = new byte[4];
            BinaryPrimitives.WriteInt32BigEndian(algIdLenPrefix, algorithmIdBytes.Length);

            byte[] partyUEmpty = new byte[4]; // Length 0 (32-bit big-endian)
            byte[] partyVEmpty = new byte[4]; // Length 0 (32-bit big-endian)

            byte[] suppPubInfo = new byte[4];
            BinaryPrimitives.WriteInt32BigEndian(suppPubInfo, keyDataLenBits);

            // Build the hash input: counter (1, 32-bit BE) || Z || otherInfo
            byte[] counter = new byte[4];
            BinaryPrimitives.WriteInt32BigEndian(counter, 1);

            int totalLen = counter.Length + sharedSecret.Length +
                           algIdLenPrefix.Length + algorithmIdBytes.Length +
                           partyUEmpty.Length + partyVEmpty.Length + suppPubInfo.Length;

            byte[] hashInput = new byte[totalLen];
            int pos = 0;
            Buffer.BlockCopy(counter, 0, hashInput, pos, counter.Length); pos += counter.Length;
            Buffer.BlockCopy(sharedSecret, 0, hashInput, pos, sharedSecret.Length); pos += sharedSecret.Length;
            Buffer.BlockCopy(algIdLenPrefix, 0, hashInput, pos, algIdLenPrefix.Length); pos += algIdLenPrefix.Length;
            Buffer.BlockCopy(algorithmIdBytes, 0, hashInput, pos, algorithmIdBytes.Length); pos += algorithmIdBytes.Length;
            Buffer.BlockCopy(partyUEmpty, 0, hashInput, pos, partyUEmpty.Length); pos += partyUEmpty.Length;
            Buffer.BlockCopy(partyVEmpty, 0, hashInput, pos, partyVEmpty.Length); pos += partyVEmpty.Length;
            Buffer.BlockCopy(suppPubInfo, 0, hashInput, pos, suppPubInfo.Length);

            byte[] derivedKey = SHA256.HashData(hashInput);

            // Truncate to the desired key length.
            int keyDataLenBytes = keyDataLenBits / 8;
            if (derivedKey.Length > keyDataLenBytes)
            {
                byte[] truncated = new byte[keyDataLenBytes];
                Buffer.BlockCopy(derivedKey, 0, truncated, 0, keyDataLenBytes);
                CryptographicOperations.ZeroMemory(derivedKey);
                return truncated;
            }

            return derivedKey;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
        }
    }

    /// <summary>
    /// Resolves an RSA key from a <see cref="SecurityKey"/>.
    /// </summary>
    private static RSA ResolveRsaKey(SecurityKey key)
    {
        if (key is RsaSecurityKey rsaKey)
        {
            return rsaKey.Rsa ?? RSA.Create(rsaKey.Parameters);
        }

        if (key is JsonWebKey jwk && string.Equals(jwk.Kty, "RSA", StringComparison.OrdinalIgnoreCase))
        {
            RSAParameters rsaParams = new()
            {
                Modulus = Base64UrlDecode(jwk.N),
                Exponent = Base64UrlDecode(jwk.E)
            };

            // Include private key components if available.
            if (!string.IsNullOrEmpty(jwk.D))
            {
                rsaParams.D = Base64UrlDecode(jwk.D);
            }

            RSA rsa = RSA.Create();
            rsa.ImportParameters(rsaParams);
            return rsa;
        }

        throw new InvalidOperationException(
            $"Cannot resolve RSA key from security key of type '{key.GetType().Name}'.");
    }

    /// <summary>
    /// Resolves EC public parameters from a <see cref="SecurityKey"/> for ECDH-ES key agreement.
    /// </summary>
    private static ECParameters ResolveEcPublicParameters(SecurityKey key)
    {
        if (key is ECDsaSecurityKey ecdsaKey)
        {
            return ecdsaKey.ECDsa.ExportParameters(false);
        }

        if (key is JsonWebKey jwk && string.Equals(jwk.Kty, "EC", StringComparison.OrdinalIgnoreCase))
        {
            ECCurve curve = jwk.Crv switch
            {
                "P-256" => ECCurve.NamedCurves.nistP256,
                "P-384" => ECCurve.NamedCurves.nistP384,
                "P-521" => ECCurve.NamedCurves.nistP521,
                _ => throw new InvalidOperationException($"Unsupported EC curve: '{jwk.Crv}'.")
            };

            return new ECParameters
            {
                Curve = curve,
                Q = new ECPoint
                {
                    X = Base64UrlDecode(jwk.X),
                    Y = Base64UrlDecode(jwk.Y)
                }
            };
        }

        throw new InvalidOperationException(
            $"Cannot resolve EC parameters from security key of type '{key.GetType().Name}'.");
    }

    /// <summary>
    /// Returns the CEK size in bytes for the given content encryption algorithm.
    /// </summary>
    private static int GetCekSizeBytes(string encHeader)
    {
        return encHeader switch
        {
            "A128GCM" => 16,      // 128-bit key
            "A256GCM" => 32,      // 256-bit key
            "A128CBC-HS256" => 32, // 256-bit key (128 MAC + 128 enc)
            "A256CBC-HS512" => 64, // 512-bit key (256 MAC + 256 enc)
            _ => throw new InvalidOperationException($"Unknown CEK size for algorithm: '{encHeader}'.")
        };
    }

    /// <summary>
    /// Gets the JOSE curve name for an <see cref="ECCurve"/>.
    /// </summary>
    private static string GetCurveName(ECCurve curve)
    {
        if (curve.Oid?.FriendlyName == ECCurve.NamedCurves.nistP256.Oid?.FriendlyName ||
            curve.Oid?.Value == ECCurve.NamedCurves.nistP256.Oid?.Value)
            return "P-256";
        if (curve.Oid?.FriendlyName == ECCurve.NamedCurves.nistP384.Oid?.FriendlyName ||
            curve.Oid?.Value == ECCurve.NamedCurves.nistP384.Oid?.Value)
            return "P-384";
        if (curve.Oid?.FriendlyName == ECCurve.NamedCurves.nistP521.Oid?.FriendlyName ||
            curve.Oid?.Value == ECCurve.NamedCurves.nistP521.Oid?.Value)
            return "P-521";

        throw new InvalidOperationException($"Unsupported EC curve OID: '{curve.Oid?.Value}'.");
    }

    /// <summary>
    /// Resolves an OIDC algorithm name from a Microsoft.IdentityModel algorithm constant.
    /// </summary>
    private static string ResolveOidcAlgName(string msAlgorithm)
    {
        foreach (KeyValuePair<string, string> kvp in KeyManagementAlgorithmMap)
        {
            if (string.Equals(kvp.Value, msAlgorithm, StringComparison.OrdinalIgnoreCase))
                return kvp.Key;
        }

        return msAlgorithm;
    }

    /// <summary>
    /// Resolves an OIDC enc name from a Microsoft.IdentityModel algorithm constant.
    /// </summary>
    private static string ResolveOidcEncName(string msAlgorithm)
    {
        foreach (KeyValuePair<string, string> kvp in ContentEncryptionAlgorithmMap)
        {
            if (string.Equals(kvp.Value, msAlgorithm, StringComparison.OrdinalIgnoreCase))
                return kvp.Key;
        }

        return msAlgorithm;
    }

    /// <summary>
    /// Base64url encoding per RFC 4648 Section 5.
    /// </summary>
    private static string Base64UrlEncode(byte[] data)
    {
        return Convert.ToBase64String(data)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    /// <summary>
    /// Base64url decoding per RFC 4648 Section 5.
    /// </summary>
    private static byte[] Base64UrlDecode(string input)
    {
        string padded = input.Replace('-', '+').Replace('_', '/');
        int mod = padded.Length % 4;
        if (mod == 2) padded += "==";
        else if (mod == 3) padded += "=";
        return Convert.FromBase64String(padded);
    }

    /// <summary>
    /// Generates a cryptographic key pair appropriate for the given algorithm.
    /// Returns the private key bytes and a JWK representing the public key.
    /// </summary>
    private static (byte[] PrivateKeyBytes, JsonWebKey PublicJwk) GenerateKeyPair(string algorithm)
    {
        if (algorithm.StartsWith("RSA", StringComparison.OrdinalIgnoreCase))
        {
            RSA rsa = RSA.Create(2048);
            byte[] privateKeyBytes = rsa.ExportPkcs8PrivateKey();

            RsaSecurityKey publicKey = new(rsa.ExportParameters(false));
            JsonWebKey publicJwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(publicKey);
            publicJwk.Use = "enc";
            publicJwk.Alg = algorithm;

            rsa.Dispose();
            return (privateKeyBytes, publicJwk);
        }

        if (algorithm.StartsWith("ECDH", StringComparison.OrdinalIgnoreCase))
        {
            ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] privateKeyBytes = ecdsa.ExportPkcs8PrivateKey();

            ECDsaSecurityKey publicKey = new(ECDsa.Create(ecdsa.ExportParameters(false)));
            JsonWebKey publicJwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(publicKey);
            publicJwk.Use = "enc";
            publicJwk.Alg = algorithm;

            ecdsa.Dispose();
            return (privateKeyBytes, publicJwk);
        }

        if (algorithm.StartsWith("A", StringComparison.OrdinalIgnoreCase)
            && algorithm.EndsWith("KW", StringComparison.OrdinalIgnoreCase))
        {
            int keySize = algorithm.Contains("128") ? 16 : 32;
            byte[] symmetricKeyBytes = RandomNumberGenerator.GetBytes(keySize);

            SymmetricSecurityKey symmetricKey = new(symmetricKeyBytes);
            JsonWebKey publicJwk = JsonWebKeyConverter.ConvertFromSymmetricSecurityKey(symmetricKey);
            publicJwk.Use = "enc";
            publicJwk.Alg = algorithm;

            // For symmetric algorithms, the "public" key is the same as the private key.
            // It is encrypted at rest when stored.
            return ((byte[])symmetricKeyBytes.Clone(), publicJwk);
        }

        throw new ArgumentException(
            $"Unsupported algorithm for key generation: '{algorithm}'.", nameof(algorithm));
    }

    /// <summary>
    /// Generates a unique key identifier suitable for JWK "kid" values.
    /// </summary>
    private static string GenerateKeyId()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(16);
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    // ── Internal DTO for parsing JWE config from client Jwks field ─────

    /// <summary>
    /// Internal representation of JWE configuration parsed from the client's Jwks JSON.
    /// </summary>
    private sealed class JweClientConfig
    {
        public string? IdTokenEncryptedResponseAlg { get; set; }
        public string? IdTokenEncryptedResponseEnc { get; set; }
        public string? AccessTokenEncryptedResponseAlg { get; set; }
        public string? AccessTokenEncryptedResponseEnc { get; set; }
        public string? UserinfoEncryptedResponseAlg { get; set; }
        public string? UserinfoEncryptedResponseEnc { get; set; }
        public string? RequestObjectEncryptionAlg { get; set; }
        public string? RequestObjectEncryptionEnc { get; set; }
        public string? EncryptionJwksUri { get; set; }
        public string? EncryptionJwks { get; set; }
    }
}

/// <summary>
/// Options for <see cref="JweTokenEncryptionService"/>. Mapped from <c>JweOptions</c>
/// (Server layer) at DI registration time.
/// This indirection keeps the Infrastructure project decoupled from Server configuration classes.
/// </summary>
public sealed class JweEncryptionServiceOptions
{
    /// <summary>
    /// Whether JWE token encryption is enabled server-wide.
    /// When disabled, all encryption requests return the original JWS unchanged.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Default content encryption algorithm when a client specifies a key management
    /// algorithm but does not specify a content encryption algorithm.
    /// </summary>
    public string DefaultContentEncryption { get; set; } = "A256GCM";

    /// <summary>
    /// Allowed key management algorithms. Requests specifying an algorithm
    /// not in this list will be rejected.
    /// </summary>
    public string[] AllowedAlgorithms { get; set; } =
    [
        "RSA-OAEP",
        "RSA-OAEP-256",
        "ECDH-ES",
        "ECDH-ES+A128KW",
        "ECDH-ES+A256KW",
        "A128KW",
        "A256KW"
    ];

    /// <summary>
    /// Allowed content encryption algorithms. Requests specifying an algorithm
    /// not in this list will be rejected.
    /// </summary>
    public string[] AllowedContentEncryptions { get; set; } =
    [
        "A128CBC-HS256",
        "A256CBC-HS512",
        "A128GCM",
        "A256GCM"
    ];
}
