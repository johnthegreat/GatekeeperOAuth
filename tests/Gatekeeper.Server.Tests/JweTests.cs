using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Crypto;
using Gatekeeper.Infrastructure.Persistence;
using Gatekeeper.Infrastructure.TokenEngine;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using NSubstitute;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration and unit tests for JWE (JSON Web Encryption) token encryption
/// per RFC 7516 — Stream 8 of Phase 5.
///
/// Tests cover:
///   - JWE compact serialization format (5-part dot-separated).
///   - Passthrough when no encryption is configured.
///   - RSA-OAEP encrypt/decrypt round-trip with nested JWS verification.
///   - ECDH-ES encrypt/decrypt round-trip.
///   - Unsupported algorithm rejection.
///   - Correct <c>cty: "JWT"</c> header in nested JWTs.
///   - Encryption key rotation creates new keys and deactivates old.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class JweTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;

    /// <summary>
    /// Initializes a new instance of <see cref="JweTests"/> with the shared factory.
    /// </summary>
    public JweTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    /// <inheritdoc />
    public Task InitializeAsync() => Task.CompletedTask;

    /// <inheritdoc />
    public Task DisposeAsync() => Task.CompletedTask;

    // ── Test Helpers ─────────────────────────────────────────────────────

    /// <summary>
    /// Creates a signed JWT (JWS) for use as the inner token in JWE tests.
    /// Uses an ephemeral ECDSA key for signing.
    /// </summary>
    private static (string Jws, ECDsa SigningKey) CreateTestJws(string subject = "test-user", string clientId = "test-client")
    {
        ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECDsaSecurityKey signingKey = new(ecdsa) { KeyId = "test-signing-key" };

        SecurityTokenDescriptor descriptor = new()
        {
            TokenType = "at+jwt",
            Issuer = "https://test.gatekeeper.local",
            Audience = clientId,
            IssuedAt = DateTime.UtcNow,
            NotBefore = DateTime.UtcNow,
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(signingKey, SecurityAlgorithms.EcdsaSha256),
            Claims = new Dictionary<string, object>
            {
                ["sub"] = subject,
                ["client_id"] = clientId,
                ["jti"] = Guid.NewGuid().ToString("N"),
                ["scope"] = "openid profile"
            }
        };

        JsonWebTokenHandler handler = new();
        string jws = handler.CreateToken(descriptor);
        return (jws, ecdsa);
    }

    /// <summary>
    /// Creates an RSA key pair and returns a JWKS JSON string with the public key
    /// and the RSA instance for decryption.
    /// Uses manual JWK construction to ensure all RSA parameters are serialized correctly,
    /// since <see cref="System.Text.Json.JsonSerializer"/> does not reliably serialize
    /// <see cref="JsonWebKey"/> properties (they use Newtonsoft.Json attributes internally).
    /// </summary>
    private static (string JwksJson, RSA RsaKey) CreateRsaEncryptionKeyPair()
    {
        RSA rsa = RSA.Create(2048);
        RsaSecurityKey publicSecurityKey = new(rsa.ExportParameters(false));
        JsonWebKey jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(publicSecurityKey);
        string kid = "rsa-enc-kid-" + Guid.NewGuid().ToString("N")[..8];

        string jwksJson = JsonSerializer.Serialize(new
        {
            keys = new[]
            {
                new
                {
                    kty = jwk.Kty,
                    n = jwk.N,
                    e = jwk.E,
                    kid,
                    use = "enc"
                }
            }
        });
        return (jwksJson, rsa);
    }

    /// <summary>
    /// Creates an EC key pair (P-256) and returns a JWKS JSON string with the public key
    /// and the ECDiffieHellman instance for decryption.
    /// Uses manual JWK construction to ensure all EC parameters are serialized correctly.
    /// Returns an <see cref="ECDiffieHellman"/> key since ECDH-ES is a key agreement algorithm.
    /// </summary>
    private static (string JwksJson, ECDiffieHellman EcKey) CreateEcEncryptionKeyPair()
    {
        ECDiffieHellman ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        ECParameters ecParams = ecdh.ExportParameters(false);
        string kid = "ec-enc-kid-" + Guid.NewGuid().ToString("N")[..8];

        string jwksJson = JsonSerializer.Serialize(new
        {
            keys = new[]
            {
                new
                {
                    kty = "EC",
                    crv = "P-256",
                    x = Base64UrlEncode(ecParams.Q.X!),
                    y = Base64UrlEncode(ecParams.Q.Y!),
                    kid,
                    use = "enc"
                }
            }
        });
        return (jwksJson, ecdh);
    }

    /// <summary>
    /// Base64url encoding per RFC 4648.
    /// </summary>
    private static string Base64UrlEncode(byte[] data)
    {
        return Convert.ToBase64String(data)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    /// <summary>
    /// Creates a test client in the database with JWE configuration.
    /// </summary>
    private async Task<Client> CreateTestClientWithJweConfigAsync(
        GatekeeperDbContext db,
        string? algId = null, string? encId = null,
        string? algAccess = null, string? encAccess = null,
        string? encryptionJwks = null,
        string? encryptionJwksUri = null,
        string? existingJwks = null)
    {
        // Build the JWE configuration JSON to embed in the client's Jwks field.
        var jweConfig = new Dictionary<string, object?>();

        if (algId is not null) jweConfig["idTokenEncryptedResponseAlg"] = algId;
        if (encId is not null) jweConfig["idTokenEncryptedResponseEnc"] = encId;
        if (algAccess is not null) jweConfig["accessTokenEncryptedResponseAlg"] = algAccess;
        if (encAccess is not null) jweConfig["accessTokenEncryptedResponseEnc"] = encAccess;
        if (encryptionJwks is not null) jweConfig["encryptionJwks"] = encryptionJwks;
        if (encryptionJwksUri is not null) jweConfig["encryptionJwksUri"] = encryptionJwksUri;

        var jwksDocument = new Dictionary<string, object>();

        if (jweConfig.Count > 0)
            jwksDocument["jwe"] = jweConfig;

        if (existingJwks is not null)
        {
            // Merge the "keys" from existingJwks into the document.
            using JsonDocument existingDoc = JsonDocument.Parse(existingJwks);
            if (existingDoc.RootElement.TryGetProperty("keys", out JsonElement keysElement))
            {
                jwksDocument["keys"] = JsonSerializer.Deserialize<JsonElement>(keysElement.GetRawText());
            }
        }

        // Ensure a tenant exists.
        Tenant? tenant = await db.Tenants.FirstOrDefaultAsync();
        if (tenant is null)
        {
            tenant = new Tenant
            {
                Id = Guid.NewGuid(),
                Name = "Test Tenant",
                Slug = "test-" + Guid.NewGuid().ToString("N")[..8],
                SchemaName = "public",
                IsActive = true,
                CreatedAt = DateTimeOffset.UtcNow,
                UpdatedAt = DateTimeOffset.UtcNow
            };
            db.Tenants.Add(tenant);
            await db.SaveChangesAsync();
        }

        string clientIdStr = "jwe-test-" + Guid.NewGuid().ToString("N")[..8];

        Client client = new()
        {
            Id = Guid.NewGuid(),
            TenantId = tenant.Id,
            ClientId = clientIdStr,
            ClientName = "JWE Test Client",
            ClientType = ClientType.Confidential,
            IsActive = true,
            RequireClientSecret = true,
            RequirePkce = false,
            AllowedGrantTypes = "client_credentials",
            AccessTokenLifetimeSeconds = 300,
            AllowOfflineAccess = false,
            AccessTokenFormat = AccessTokenFormat.Jwt,
            Jwks = JsonSerializer.Serialize(jwksDocument),
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        db.Clients.Add(client);
        await db.SaveChangesAsync();

        return client;
    }

    /// <summary>
    /// Creates a <see cref="JweTokenEncryptionService"/> using the shared test infrastructure.
    /// </summary>
    private JweTokenEncryptionService CreateService(
        GatekeeperDbContext db, JweEncryptionServiceOptions? options = null)
    {
        IKeyEncryptionService keyEncryption = CreateTestKeyEncryptionService();
        IEventPublisher eventPublisher = Substitute.For<IEventPublisher>();
        eventPublisher.PublishAsync(Arg.Any<DomainEvent>(), Arg.Any<CancellationToken>())
            .Returns(Task.CompletedTask);

        IHttpClientFactory httpClientFactory = Substitute.For<IHttpClientFactory>();
        httpClientFactory.CreateClient(Arg.Any<string>()).Returns(new HttpClient());

        IOptions<JweEncryptionServiceOptions> opts = Options.Create(options ?? new JweEncryptionServiceOptions());

        return new JweTokenEncryptionService(
            db,
            keyEncryption,
            eventPublisher,
            httpClientFactory,
            opts,
            NullLogger<JweTokenEncryptionService>.Instance);
    }

    /// <summary>
    /// Creates the test key encryption service using the factory's known KEK.
    /// </summary>
    private static IKeyEncryptionService CreateTestKeyEncryptionService()
    {
        byte[] kek = Convert.FromHexString(GatekeeperWebApplicationFactory.TestKek);
        return new AesGcmKeyEncryptionService(kek);
    }

    /// <summary>
    /// Resolves a scoped <see cref="GatekeeperDbContext"/> from the test factory.
    /// </summary>
    private GatekeeperDbContext GetDbContext()
    {
        IServiceScope scope = _factory.Services.CreateScope();
        return scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
    }

    // ── Tests ────────────────────────────────────────────────────────────

    /// <summary>
    /// Encrypting a JWS with RSA-OAEP produces a valid JWE in 5-part compact serialization.
    /// </summary>
    [Fact]
    public async Task Jwe_EncryptToken_ProducesValidJwe()
    {
        GatekeeperDbContext db = GetDbContext();
        (string jwksJson, RSA rsaKey) = CreateRsaEncryptionKeyPair();

        Client client = await CreateTestClientWithJweConfigAsync(
            db,
            algId: "RSA-OAEP",
            encId: "A256GCM",
            encryptionJwks: jwksJson);

        JweTokenEncryptionService service = CreateService(db);
        (string jws, ECDsa signingKey) = CreateTestJws();

        string result = await service.EncryptTokenAsync(
            jws, client.Id, TokenEncryptionPurpose.IdToken);

        // JWE compact serialization has exactly 5 dot-separated parts.
        string[] parts = result.Split('.');
        parts.Should().HaveCount(5, "JWE compact serialization must have 5 parts");

        // Each part should be non-empty (Base64url-encoded).
        foreach (string part in parts)
        {
            part.Should().NotBeEmpty("each JWE part must be non-empty");
        }

        // Verify the result is different from the input JWS.
        result.Should().NotBe(jws);

        signingKey.Dispose();
        rsaKey.Dispose();
    }

    /// <summary>
    /// When no encryption is configured for the client, the original JWS is returned unchanged.
    /// </summary>
    [Fact]
    public async Task Jwe_NoEncryptionConfigured_ReturnOriginalJws()
    {
        GatekeeperDbContext db = GetDbContext();

        // Create client with no JWE configuration.
        Client client = await CreateTestClientWithJweConfigAsync(db);

        JweTokenEncryptionService service = CreateService(db);
        (string jws, ECDsa signingKey) = CreateTestJws();

        string result = await service.EncryptTokenAsync(
            jws, client.Id, TokenEncryptionPurpose.IdToken);

        result.Should().Be(jws, "when no encryption is configured, the original JWS should be returned");

        signingKey.Dispose();
    }

    /// <summary>
    /// RSA-OAEP encryption round-trip: encrypt, then manually decrypt with RSA private key
    /// and AES-256-GCM, and verify the inner JWS.
    /// Manual decryption is used because the JWE is constructed manually in the service
    /// (to work around Microsoft.IdentityModel limitations with RSA-OAEP + A256GCM).
    /// </summary>
    [Fact]
    public async Task Jwe_RsaOaep_Roundtrip()
    {
        GatekeeperDbContext db = GetDbContext();
        (string jwksJson, RSA rsaKey) = CreateRsaEncryptionKeyPair();

        Client client = await CreateTestClientWithJweConfigAsync(
            db,
            algAccess: "RSA-OAEP",
            encAccess: "A256GCM",
            encryptionJwks: jwksJson);

        JweTokenEncryptionService service = CreateService(db);
        (string jws, ECDsa signingKey) = CreateTestJws();

        string jwe = await service.EncryptTokenAsync(
            jws, client.Id, TokenEncryptionPurpose.AccessToken);

        // Parse the JWE compact serialization.
        string[] parts = jwe.Split('.');
        parts.Should().HaveCount(5);

        // Parse the header.
        string headerJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[0]));
        using JsonDocument headerDoc = JsonDocument.Parse(headerJson);
        headerDoc.RootElement.GetProperty("alg").GetString().Should().Be("RSA-OAEP");
        headerDoc.RootElement.GetProperty("enc").GetString().Should().Be("A256GCM");

        // Unwrap the CEK using the RSA private key.
        byte[] wrappedKey = Base64UrlDecode(parts[1]);
        byte[] cek = rsaKey.Decrypt(wrappedKey, RSAEncryptionPadding.OaepSHA1);

        // Decrypt the ciphertext using AES-256-GCM.
        byte[] iv = Base64UrlDecode(parts[2]);
        byte[] ciphertext = Base64UrlDecode(parts[3]);
        byte[] tag = Base64UrlDecode(parts[4]);
        byte[] aad = Encoding.ASCII.GetBytes(parts[0]);

        byte[] decryptedBytes = new byte[ciphertext.Length];
        using AesGcm aesGcm = new(cek, 16);
        aesGcm.Decrypt(iv, ciphertext, tag, decryptedBytes, aad);

        string innerJws = Encoding.UTF8.GetString(decryptedBytes);

        // Validate the inner JWS.
        JsonWebTokenHandler tokenHandler = new();
        TokenValidationResult validationResult = await tokenHandler.ValidateTokenAsync(innerJws,
            new TokenValidationParameters
            {
                ValidIssuer = "https://test.gatekeeper.local",
                ValidateIssuer = true,
                ValidateAudience = false,
                ValidateLifetime = true,
                IssuerSigningKey = new ECDsaSecurityKey(signingKey),
                ValidTypes = ["at+jwt"],
                ClockSkew = TimeSpan.FromMinutes(1)
            });

        validationResult.IsValid.Should().BeTrue(
            "decrypted JWE should yield a valid inner JWS. Error: {0}",
            validationResult.Exception?.Message);

        // Verify inner claims are preserved.
        validationResult.Claims.Should().ContainKey("sub");
        validationResult.Claims["sub"].ToString().Should().Be("test-user");

        signingKey.Dispose();
        rsaKey.Dispose();
    }

    /// <summary>
    /// ECDH-ES encryption round-trip: encrypt, then decrypt manually and verify the inner JWS.
    /// Manual decryption is required because Microsoft.IdentityModel does not natively support
    /// ECDH-ES decryption. The test implements Concat KDF derivation and AES-CBC-HMAC decryption
    /// per RFC 7518 Sections 4.6 and 5.2.
    /// </summary>
    [Fact]
    public async Task Jwe_EcdhEs_Roundtrip()
    {
        GatekeeperDbContext db = GetDbContext();
        (string jwksJson, ECDiffieHellman ecKey) = CreateEcEncryptionKeyPair();

        Client client = await CreateTestClientWithJweConfigAsync(
            db,
            algId: "ECDH-ES",
            encId: "A128CBC-HS256",
            encryptionJwks: jwksJson);

        JweTokenEncryptionService service = CreateService(db);
        (string jws, ECDsa signingKey) = CreateTestJws();

        string jwe = await service.EncryptTokenAsync(
            jws, client.Id, TokenEncryptionPurpose.IdToken);

        // JWE should have 5 parts.
        string[] parts = jwe.Split('.');
        parts.Should().HaveCount(5);

        // Parse the JWE header to extract the ephemeral public key (epk).
        string headerJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[0]));
        using JsonDocument headerDoc = JsonDocument.Parse(headerJson);
        JsonElement header = headerDoc.RootElement;

        header.GetProperty("alg").GetString().Should().Be("ECDH-ES");
        header.GetProperty("enc").GetString().Should().Be("A128CBC-HS256");
        header.TryGetProperty("epk", out JsonElement epkElement).Should().BeTrue(
            "ECDH-ES JWE must include an epk (ephemeral public key) header");

        // Reconstruct the ephemeral public key from the epk header.
        string epkX = epkElement.GetProperty("x").GetString()!;
        string epkY = epkElement.GetProperty("y").GetString()!;

        ECParameters ephemeralPublicParams = new()
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = Base64UrlDecode(epkX),
                Y = Base64UrlDecode(epkY)
            }
        };

        using ECDiffieHellman ephemeralPublic = ECDiffieHellman.Create(ephemeralPublicParams);

        // Derive the CEK using the recipient's private key and the sender's ephemeral public key.
        byte[] cek = DeriveKeyWithConcatKdf(ecKey, ephemeralPublic.PublicKey, "A128CBC-HS256", 256);

        // For ECDH-ES direct, the encrypted key part (parts[1]) should be empty.
        parts[1].Should().BeEmpty("ECDH-ES direct key agreement uses an empty encrypted key");

        // Decrypt using AES-128-CBC-HMAC-SHA-256.
        byte[] iv = Base64UrlDecode(parts[2]);
        byte[] ciphertext = Base64UrlDecode(parts[3]);
        byte[] tag = Base64UrlDecode(parts[4]);
        byte[] aad = Encoding.ASCII.GetBytes(parts[0]);

        // Verify authentication tag per RFC 7518 Section 5.2.
        int halfLen = cek.Length / 2;
        byte[] macKey = cek[..halfLen];
        byte[] encKey = cek[halfLen..];

        byte[] al = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(al, (long)aad.Length * 8);

        byte[] hmacInput = new byte[aad.Length + iv.Length + ciphertext.Length + al.Length];
        int offset = 0;
        Buffer.BlockCopy(aad, 0, hmacInput, offset, aad.Length); offset += aad.Length;
        Buffer.BlockCopy(iv, 0, hmacInput, offset, iv.Length); offset += iv.Length;
        Buffer.BlockCopy(ciphertext, 0, hmacInput, offset, ciphertext.Length); offset += ciphertext.Length;
        Buffer.BlockCopy(al, 0, hmacInput, offset, al.Length);

        using HMACSHA256 hmac = new(macKey);
        byte[] fullTag = hmac.ComputeHash(hmacInput);
        byte[] expectedTag = fullTag[..(fullTag.Length / 2)];

        tag.Should().BeEquivalentTo(expectedTag, "authentication tag must be valid");

        // Decrypt the ciphertext.
        byte[] decryptedBytes;
        using (Aes aes = Aes.Create())
        {
            aes.Key = encKey;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;

            using ICryptoTransform decryptor = aes.CreateDecryptor();
            decryptedBytes = decryptor.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
        }

        string innerJws = Encoding.UTF8.GetString(decryptedBytes);

        // Validate the inner JWS.
        JsonWebTokenHandler tokenHandler = new();
        TokenValidationResult validationResult = await tokenHandler.ValidateTokenAsync(innerJws,
            new TokenValidationParameters
            {
                ValidIssuer = "https://test.gatekeeper.local",
                ValidateIssuer = true,
                ValidateAudience = false,
                ValidateLifetime = true,
                IssuerSigningKey = new ECDsaSecurityKey(signingKey),
                ValidTypes = ["at+jwt"],
                ClockSkew = TimeSpan.FromMinutes(1)
            });

        validationResult.IsValid.Should().BeTrue(
            "ECDH-ES decrypted JWE should yield a valid inner JWS. Error: {0}",
            validationResult.Exception?.Message);

        validationResult.Claims["sub"].ToString().Should().Be("test-user");

        signingKey.Dispose();
        ecKey.Dispose();
    }

    /// <summary>
    /// Derives a content encryption key using Concat KDF per NIST SP 800-56A
    /// and RFC 7518 Section 4.6.2. Used for ECDH-ES test decryption.
    /// </summary>
    private static byte[] DeriveKeyWithConcatKdf(
        ECDiffieHellman privateKey, ECDiffieHellmanPublicKey publicKey,
        string algorithmId, int keyDataLenBits)
    {
        byte[] sharedSecret = privateKey.DeriveRawSecretAgreement(publicKey);

        try
        {
            byte[] algorithmIdBytes = Encoding.ASCII.GetBytes(algorithmId);
            byte[] algIdLenPrefix = new byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(algIdLenPrefix, algorithmIdBytes.Length);

            byte[] partyUEmpty = new byte[4];
            byte[] partyVEmpty = new byte[4];

            byte[] suppPubInfo = new byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(suppPubInfo, keyDataLenBits);

            byte[] counter = new byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(counter, 1);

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

            int keyDataLenBytes = keyDataLenBits / 8;
            if (derivedKey.Length > keyDataLenBytes)
            {
                byte[] truncated = new byte[keyDataLenBytes];
                Buffer.BlockCopy(derivedKey, 0, truncated, 0, keyDataLenBytes);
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
    /// Specifying an unsupported algorithm throws an <see cref="InvalidOperationException"/>.
    /// </summary>
    [Fact]
    public async Task Jwe_UnsupportedAlgorithm_Rejected()
    {
        GatekeeperDbContext db = GetDbContext();
        (string jwksJson, RSA rsaKey) = CreateRsaEncryptionKeyPair();

        // Configure with a non-allowed algorithm.
        JweEncryptionServiceOptions restrictedOptions = new()
        {
            Enabled = true,
            AllowedAlgorithms = ["RSA-OAEP"], // Only RSA-OAEP allowed
            AllowedContentEncryptions = ["A256GCM"]
        };

        Client client = await CreateTestClientWithJweConfigAsync(
            db,
            algId: "RSA-OAEP-256", // Not in allowed list
            encId: "A256GCM",
            encryptionJwks: jwksJson);

        JweTokenEncryptionService service = CreateService(db, restrictedOptions);
        (string jws, ECDsa signingKey) = CreateTestJws();

        Func<Task> act = async () => await service.EncryptTokenAsync(
            jws, client.Id, TokenEncryptionPurpose.IdToken);

        await act.Should().ThrowAsync<InvalidOperationException>()
            .WithMessage("*not allowed*");

        signingKey.Dispose();
        rsaKey.Dispose();
    }

    /// <summary>
    /// Nested JWE has the correct <c>cty: "JWT"</c> header per RFC 7519 Section 5.2.
    /// </summary>
    [Fact]
    public async Task Jwe_NestedJwt_HasCorrectCtyHeader()
    {
        GatekeeperDbContext db = GetDbContext();
        (string jwksJson, RSA rsaKey) = CreateRsaEncryptionKeyPair();

        Client client = await CreateTestClientWithJweConfigAsync(
            db,
            algId: "RSA-OAEP",
            encId: "A256GCM",
            encryptionJwks: jwksJson);

        JweTokenEncryptionService service = CreateService(db);
        (string jws, ECDsa signingKey) = CreateTestJws();

        string jwe = await service.EncryptTokenAsync(
            jws, client.Id, TokenEncryptionPurpose.IdToken);

        // Parse the protected header (first part of the JWE compact serialization).
        string[] parts = jwe.Split('.');
        parts.Should().HaveCount(5);

        // Decode the header.
        string headerJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[0]));
        using JsonDocument headerDoc = JsonDocument.Parse(headerJson);
        JsonElement header = headerDoc.RootElement;

        // Verify cty header is present and equals "JWT" per RFC 7519 Section 5.2.
        header.TryGetProperty("cty", out JsonElement ctyElement).Should().BeTrue(
            "nested JWE must have a 'cty' header");
        ctyElement.GetString().Should().Be("JWT",
            "cty header must be 'JWT' for nested JWT per RFC 7519 Section 5.2");

        // Verify alg and enc headers.
        header.GetProperty("alg").GetString().Should().Be("RSA-OAEP");
        header.GetProperty("enc").GetString().Should().Be("A256GCM");

        signingKey.Dispose();
        rsaKey.Dispose();
    }

    /// <summary>
    /// After key rotation, the service creates new keys and deactivates old ones.
    /// </summary>
    [Fact]
    public async Task Jwe_EncryptionKeyRotation_UsesNewKey()
    {
        GatekeeperDbContext db = GetDbContext();
        JweTokenEncryptionService service = CreateService(db);

        // Create an initial key.
        EncryptionKey originalKey = await service.CreateEncryptionKeyAsync("RSA-OAEP");
        originalKey.IsActive.Should().BeTrue();
        originalKey.KeyId.Should().NotBeNullOrWhiteSpace();
        originalKey.Algorithm.Should().Be("RSA-OAEP");

        // Rotate keys.
        await service.RotateKeysAsync();

        // Verify old key is deactivated.
        EncryptionKey? oldKey = await db.Set<EncryptionKey>()
            .AsNoTracking()
            .FirstOrDefaultAsync(k => k.Id == originalKey.Id);
        oldKey.Should().NotBeNull();
        oldKey!.IsActive.Should().BeFalse("original key should be deactivated after rotation");
        oldKey.RotatedAt.Should().NotBeNull("rotation timestamp should be set");

        // Verify new key exists and is active.
        EncryptionKey? newKey = await service.GetActiveKeyAsync("RSA-OAEP");
        newKey.Should().NotBeNull("a new active key should exist after rotation");
        newKey!.KeyId.Should().NotBe(originalKey.KeyId, "new key should have a different kid");
        newKey.IsActive.Should().BeTrue();
    }

    // ── Private helper methods ───────────────────────────────────────────

    /// <summary>
    /// Extracts the "kid" from the first key in a JWKS JSON string.
    /// </summary>
    private static string GetKidFromJwks(string jwksJson)
    {
        using JsonDocument doc = JsonDocument.Parse(jwksJson);
        return doc.RootElement.GetProperty("keys")[0].GetProperty("kid").GetString()!;
    }

    /// <summary>
    /// Base64url decoding per RFC 4648.
    /// </summary>
    private static byte[] Base64UrlDecode(string input)
    {
        string padded = input.Replace('-', '+').Replace('_', '/');
        int mod = padded.Length % 4;
        if (mod == 2) padded += "==";
        else if (mod == 3) padded += "=";
        return Convert.FromBase64String(padded);
    }
}
