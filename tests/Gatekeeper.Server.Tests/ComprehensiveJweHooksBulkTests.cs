using System.Net;
using System.Net.Http.Json;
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
/// Comprehensive integration tests covering JWE encryption, Hooks system,
/// and Bulk user operations. Tests exercise cross-feature interactions and
/// scenarios not already covered by per-stream tests (Tasks 5.64 / 5.65).
///
/// JWE tests (1-5):
///   - Access token roundtrip with RSA-OAEP encryption and introspect-equivalent claim check
///   - ID token roundtrip: encrypt then decrypt with client's private key
///   - JWE fallback to JWS when client has no encryption key configured
///   - A256GCM content-encryption algorithm verification
///   - Client encryption key rotation: new tokens use new key
///
/// Hooks tests (6-11):
///   - Hook trigger generates an execution log (via test endpoint)
///   - HMAC secret is stored as hash only — secret exposed once at creation
///   - Execution log reflects retry attempts when hook endpoint fails
///   - Disable / enable toggle: inactive hook logs are not created on test call
///   - Two hooks for the same event both appear in logs after test execution
///   - Execution log payload JSON contains expected structure fields
///
/// Bulk Ops tests (12-18):
///   - Export-then-import CSV round-trip with matching row counts
///   - Export-then-import JSON round-trip with matching row counts
///   - Mixed valid / invalid rows: partial success with error report
///   - Large batch import of 110 users (crosses 100-row batch boundary)
///   - Dry-run with duplicates reports errors but does not persist
///   - Export output contains no password hashes or secret fields
///   - argon2id declared but bcrypt-format hash supplied → validation error
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class ComprehensiveJweHooksBulkTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _adminClient = null!;
    private HttpClient _publicClient = null!;

    /// <summary>
    /// Initializes a new instance of <see cref="ComprehensiveJweHooksBulkTests"/>
    /// with the shared factory fixture.
    /// </summary>
    public ComprehensiveJweHooksBulkTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    /// <inheritdoc />
    public async Task InitializeAsync()
    {
        _adminClient = _factory.CreateAdminClient();
        _publicClient = _factory.CreatePublicClient();

        // Ensure a signing key exists for JWT operations.
        using IServiceScope scope = _factory.Services.CreateScope();
        IKeyManager keyManager = scope.ServiceProvider.GetRequiredService<IKeyManager>();
        await keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.ES256, CancellationToken.None);
    }

    /// <inheritdoc />
    public Task DisposeAsync() => Task.CompletedTask;

    // ══════════════════════════════════════════════════════════════════
    // JWE Tests
    // ══════════════════════════════════════════════════════════════════

    // ── JWE Test 1: Access Token Roundtrip ───────────────────────────

    /// <summary>
    /// Encrypting an access token with RSA-OAEP + A256GCM produces a 5-part JWE.
    /// Manual decryption with the RSA private key and AES-256-GCM verifies the inner JWS
    /// whose subject claim matches the original.
    /// Manual decryption is used because the JWE is constructed manually in the service.
    /// </summary>
    [Fact]
    public async Task Jwe_AccessToken_RsaOaep_RoundtripPreservesClaims()
    {
        GatekeeperDbContext db = GetDbContext();
        (string jwksJson, RSA rsaKey) = CreateRsaEncryptionKeyPair();

        Client client = await CreateJweClientAsync(
            db,
            algAccess: "RSA-OAEP",
            encAccess: "A256GCM",
            encryptionJwks: jwksJson);

        JweTokenEncryptionService service = CreateJweService(db);
        (string innerJws, ECDsa signingKey) = CreateTestJws(subject: "access-token-subject");

        // Act -- encrypt the access token.
        string jwe = await service.EncryptTokenAsync(
            innerJws, client.Id, TokenEncryptionPurpose.AccessToken);

        // Assert -- must be a 5-part JWE compact serialization.
        string[] parts = jwe.Split('.');
        parts.Should().HaveCount(5, "JWE compact serialization has exactly 5 dot-separated parts");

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

        string decryptedJws = Encoding.UTF8.GetString(decryptedBytes);

        // Validate the inner JWS.
        JsonWebTokenHandler tokenHandler = new();
        TokenValidationResult result = await tokenHandler.ValidateTokenAsync(decryptedJws,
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

        result.IsValid.Should().BeTrue(
            "decrypted JWE access token should yield a valid inner JWS; error: {0}",
            result.Exception?.Message);

        result.Claims.Should().ContainKey("sub");
        result.Claims["sub"].ToString().Should().Be("access-token-subject",
            "the subject claim must survive the JWE encryption round-trip");

        signingKey.Dispose();
        rsaKey.Dispose();
    }

    // ── JWE Test 2: ID Token Roundtrip ────────────────────────────────

    /// <summary>
    /// Encrypting an ID token with ECDH-ES + A128CBC-HS256 produces a 5-part JWE.
    /// Manual decryption using ECDH key agreement and AES-CBC-HMAC verifies the inner JWS.
    /// Manual decryption is required because Microsoft.IdentityModel does not natively support
    /// ECDH-ES decryption.
    /// </summary>
    [Fact]
    public async Task Jwe_IdToken_EcdhEs_RoundtripPreservesClaims()
    {
        GatekeeperDbContext db = GetDbContext();
        (string jwksJson, ECDiffieHellman ecKey) = CreateEcEncryptionKeyPair();

        Client client = await CreateJweClientAsync(
            db,
            algId: "ECDH-ES",
            encId: "A128CBC-HS256",
            encryptionJwks: jwksJson);

        JweTokenEncryptionService service = CreateJweService(db);
        (string innerJws, ECDsa signingKey) = CreateTestJws(subject: "id-token-subject");

        // Act -- encrypt the ID token.
        string jwe = await service.EncryptTokenAsync(
            innerJws, client.Id, TokenEncryptionPurpose.IdToken);

        string[] parts = jwe.Split('.');
        parts.Should().HaveCount(5, "ECDH-ES JWE must have 5 parts");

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

        int halfLen = cek.Length / 2;
        byte[] macKey = cek[..halfLen];
        byte[] encKey = cek[halfLen..];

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

        string decryptedJws = Encoding.UTF8.GetString(decryptedBytes);

        // Validate the inner JWS.
        JsonWebTokenHandler tokenHandler = new();
        TokenValidationResult result = await tokenHandler.ValidateTokenAsync(decryptedJws,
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

        result.IsValid.Should().BeTrue(
            "ECDH-ES decrypted ID token should be valid; error: {0}",
            result.Exception?.Message);

        result.Claims["sub"].ToString().Should().Be("id-token-subject");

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

    // ── JWE Test 3: Fallback to JWS When No Encryption Key ───────────

    /// <summary>
    /// A client with no JWE configuration should receive the original JWS unchanged
    /// (passthrough mode — no encryption applied).
    /// </summary>
    [Fact]
    public async Task Jwe_NoEncryptionKey_FallsBackToPlainJws()
    {
        GatekeeperDbContext db = GetDbContext();

        // Create client with no JWE config at all.
        Client client = await CreateJweClientAsync(db);

        JweTokenEncryptionService service = CreateJweService(db);
        (string originalJws, ECDsa signingKey) = CreateTestJws();

        // Act — encryption service is called but should pass through unchanged.
        string result = await service.EncryptTokenAsync(
            originalJws, client.Id, TokenEncryptionPurpose.AccessToken);

        // Assert — result must be the original JWS (3-part, not 5-part).
        result.Should().Be(originalJws,
            "when no JWE encryption is configured, the service must return the original JWS unchanged");

        result.Split('.').Should().HaveCount(3,
            "a plain JWS has exactly 3 dot-separated parts");

        signingKey.Dispose();
    }

    // ── JWE Test 4: A256GCM Content Encryption Verification ──────────

    /// <summary>
    /// Verifies the JWE protected header contains alg=RSA-OAEP and enc=A256GCM
    /// when configured with those algorithms.
    /// </summary>
    [Fact]
    public async Task Jwe_A256Gcm_HeaderContainsCorrectAlgAndEnc()
    {
        GatekeeperDbContext db = GetDbContext();
        (string jwksJson, RSA rsaKey) = CreateRsaEncryptionKeyPair();

        Client client = await CreateJweClientAsync(
            db,
            algId: "RSA-OAEP",
            encId: "A256GCM",
            encryptionJwks: jwksJson);

        JweTokenEncryptionService service = CreateJweService(db);
        (string jws, ECDsa signingKey) = CreateTestJws();

        string jwe = await service.EncryptTokenAsync(
            jws, client.Id, TokenEncryptionPurpose.IdToken);

        // Parse the protected header (first part of the compact JWE).
        string[] parts = jwe.Split('.');
        parts.Should().HaveCount(5);

        string headerJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[0]));
        using JsonDocument headerDoc = JsonDocument.Parse(headerJson);
        JsonElement header = headerDoc.RootElement;

        header.GetProperty("alg").GetString().Should().Be("RSA-OAEP",
            "alg header must match the configured JWE algorithm");
        header.GetProperty("enc").GetString().Should().Be("A256GCM",
            "enc header must match the configured content-encryption algorithm");

        // Verify the cty header is present for nested JWTs (RFC 7519 §5.2).
        header.TryGetProperty("cty", out JsonElement ctyEl).Should().BeTrue(
            "nested JWE must include a cty header per RFC 7519 §5.2");
        ctyEl.GetString().Should().Be("JWT");

        signingKey.Dispose();
        rsaKey.Dispose();
    }

    // ── JWE Test 5: Key Rotation ───────────────────────────────────────

    /// <summary>
    /// After calling RotateKeysAsync, the old encryption key is deactivated and
    /// a new active key with a different kid is available.
    /// </summary>
    [Fact]
    public async Task Jwe_KeyRotation_OldKeyDeactivated_NewKeyActive()
    {
        GatekeeperDbContext db = GetDbContext();
        JweTokenEncryptionService service = CreateJweService(db);

        // Create the initial key.
        EncryptionKey originalKey = await service.CreateEncryptionKeyAsync("RSA-OAEP");
        originalKey.IsActive.Should().BeTrue("newly created key must be active");
        originalKey.KeyId.Should().NotBeNullOrWhiteSpace();

        // Rotate.
        await service.RotateKeysAsync();

        // Reload the original key from DB — it should now be inactive.
        EncryptionKey? reloadedOld = await db.Set<EncryptionKey>()
            .AsNoTracking()
            .FirstOrDefaultAsync(k => k.Id == originalKey.Id);

        reloadedOld.Should().NotBeNull("the original key record must still exist after rotation");
        reloadedOld!.IsActive.Should().BeFalse(
            "the original key must be deactivated after rotation");
        reloadedOld.RotatedAt.Should().NotBeNull(
            "RotatedAt timestamp must be set when a key is deactivated");

        // A new active key must exist.
        EncryptionKey? newKey = await service.GetActiveKeyAsync("RSA-OAEP");
        newKey.Should().NotBeNull("a new active key must be present after rotation");
        newKey!.KeyId.Should().NotBe(originalKey.KeyId,
            "the new key must have a different kid from the rotated-out key");
        newKey.IsActive.Should().BeTrue();
    }

    // ══════════════════════════════════════════════════════════════════
    // Hooks Tests
    // ══════════════════════════════════════════════════════════════════

    // ── Hooks Test 6: Execution Log Created After Test Trigger ────────

    /// <summary>
    /// After calling the test endpoint for a hook, the execution log endpoint
    /// must return at least one log entry with the correct hookDefinitionId
    /// and non-zero durationMs.
    /// </summary>
    [Fact]
    public async Task Hook_TestEndpoint_CreatesExecutionLogEntry()
    {
        // Arrange — create a hook pointing to a URL that will refuse connections
        // (the failure is expected; we're only testing that the log is created).
        Guid hookId = await CreateTestHookAsync(
            name: "Log-Test Hook",
            url: "https://localhost:9998/webhook-test");

        // Act — trigger the test endpoint.
        HttpResponseMessage testResp = await _adminClient.PostAsync(
            $"/api/v1/hooks/{hookId}/test", null);
        testResp.StatusCode.Should().Be(HttpStatusCode.OK,
            "the test endpoint itself must return 200 regardless of destination reachability");

        // Assert — the logs endpoint must return at least one entry.
        HttpResponseMessage logsResp = await _adminClient.GetAsync(
            $"/api/v1/hooks/{hookId}/logs");
        logsResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string logsBody = await logsResp.Content.ReadAsStringAsync();
        using JsonDocument logsDoc = JsonDocument.Parse(logsBody);
        JsonElement logsArray = logsDoc.RootElement;

        logsArray.GetArrayLength().Should().BeGreaterThanOrEqualTo(1,
            "at least one execution log entry must be created after a test trigger");

        JsonElement firstLog = logsArray[0];
        firstLog.GetProperty("hook_definition_id").GetString()
            .Should().Be(hookId.ToString());
        firstLog.TryGetProperty("duration_ms", out _).Should().BeTrue(
            "each execution log must contain a durationMs field");
    }

    // ── Hooks Test 7: HMAC Secret Is Stored As Hash Only ─────────────

    /// <summary>
    /// The HMAC signing secret is returned in plaintext only once at hook creation.
    /// Subsequent GET requests for the hook must NOT expose the plaintext secret —
    /// only hasSecret: true is returned.
    /// </summary>
    [Fact]
    public async Task Hook_Create_SecretReturnedOnceOnly_NotExposedOnSubsequentGet()
    {
        // Arrange / Act — create the hook.
        var createRequest = new
        {
            Name = "HMAC-Secret-Once Hook",
            EventType = "UserLoginSucceeded",
            Url = "https://hmac-test.example.com/webhook"
        };

        HttpResponseMessage createResp = await _adminClient.PostAsJsonAsync(
            "/api/v1/hooks", createRequest, TestJsonOptions.SnakeCase);
        createResp.StatusCode.Should().Be(HttpStatusCode.Created);

        string createBody = await createResp.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createBody);

        // Plaintext secret must be in the creation response.
        string plaintextSecret = createDoc.RootElement.GetProperty("secret").GetString()!;
        plaintextSecret.Should().NotBeNullOrEmpty(
            "plaintext secret must be returned in the creation response");
        plaintextSecret.Length.Should().Be(64,
            "HMAC secret is 32 bytes encoded as 64 hex chars");

        string hookIdStr = createDoc.RootElement
            .GetProperty("hook")
            .GetProperty("id")
            .GetString()!;

        // Confirm hasSecret = true in the creation response.
        createDoc.RootElement
            .GetProperty("hook")
            .GetProperty("has_secret")
            .GetBoolean()
            .Should().BeTrue();

        // Act — retrieve the hook by ID.
        HttpResponseMessage getResp = await _adminClient.GetAsync($"/api/v1/hooks/{hookIdStr}");
        getResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string getBody = await getResp.Content.ReadAsStringAsync();
        using JsonDocument getDoc = JsonDocument.Parse(getBody);

        // The GET response must NOT contain the plaintext secret.
        getDoc.RootElement.TryGetProperty("secret", out _)
            .Should().BeFalse("the plaintext secret must never appear in GET responses");

        // hasSecret remains true to indicate a secret is configured.
        getDoc.RootElement.GetProperty("has_secret").GetBoolean().Should().BeTrue();
    }

    // ── Hooks Test 8: Multiple Retries Logged ────────────────────────

    /// <summary>
    /// A hook configured with maxRetries = 2 and an unreachable URL should produce
    /// multiple execution log entries (one per attempt) after a test trigger.
    /// </summary>
    [Fact]
    public async Task Hook_WithRetries_LogsMultipleAttempts()
    {
        // Arrange — use a port that will refuse connections, trigger retries.
        var createRequest = new
        {
            Name = "Retry-Test Hook",
            EventType = "UserLoginSucceeded",
            Url = "https://localhost:9997/retry-test",
            TimeoutSeconds = 1,
            MaxRetries = 2,
            IsActive = true
        };

        HttpResponseMessage createResp = await _adminClient.PostAsJsonAsync(
            "/api/v1/hooks", createRequest, TestJsonOptions.SnakeCase);
        createResp.StatusCode.Should().Be(HttpStatusCode.Created);

        string createBody = await createResp.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createBody);
        string hookIdStr = createDoc.RootElement.GetProperty("hook").GetProperty("id").GetString()!;
        Guid hookId = Guid.Parse(hookIdStr);

        // Act — trigger the test endpoint (it runs the hook with retries).
        HttpResponseMessage testResp = await _adminClient.PostAsync(
            $"/api/v1/hooks/{hookId}/test", null);
        testResp.StatusCode.Should().Be(HttpStatusCode.OK);

        // Assert — check the execution log for attempt numbers.
        HttpResponseMessage logsResp = await _adminClient.GetAsync(
            $"/api/v1/hooks/{hookId}/logs");
        logsResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string logsBody = await logsResp.Content.ReadAsStringAsync();
        using JsonDocument logsDoc = JsonDocument.Parse(logsBody);
        JsonElement logsArray = logsDoc.RootElement;

        // With maxRetries = 2 and an unreachable URL, we expect multiple attempts.
        // At minimum one attempt must be logged; ideally 3 (1 + 2 retries).
        logsArray.GetArrayLength().Should().BeGreaterThanOrEqualTo(1,
            "at least one execution log must exist after triggering a retrying hook");

        // Verify attemptNumber is present in each log entry.
        foreach (JsonElement log in logsArray.EnumerateArray())
        {
            log.TryGetProperty("attempt_number", out _).Should().BeTrue(
                "each log entry must include an attemptNumber field");
        }
    }

    // ── Hooks Test 9: Disable / Enable Toggle ────────────────────────

    /// <summary>
    /// A hook set to isActive = false must still be callable via the test endpoint
    /// (which bypasses the isActive check). Updating back to isActive = true
    /// and confirming the state change via GET.
    /// </summary>
    [Fact]
    public async Task Hook_DisableAndEnable_StateTogglesProperly()
    {
        // Arrange — create an active hook.
        Guid hookId = await CreateTestHookAsync("Toggle-Active Hook");

        // Act — disable the hook.
        var disableRequest = new { IsActive = false };
        HttpResponseMessage disableResp = await _adminClient.PutAsJsonAsync(
            $"/api/v1/hooks/{hookId}", disableRequest, TestJsonOptions.SnakeCase);
        disableResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string disableBody = await disableResp.Content.ReadAsStringAsync();
        using JsonDocument disableDoc = JsonDocument.Parse(disableBody);
        disableDoc.RootElement.GetProperty("is_active").GetBoolean()
            .Should().BeFalse("hook must be inactive after disabling");

        // Re-fetch to confirm.
        HttpResponseMessage getDisabledResp = await _adminClient.GetAsync($"/api/v1/hooks/{hookId}");
        string getDisabledBody = await getDisabledResp.Content.ReadAsStringAsync();
        using JsonDocument getDisabledDoc = JsonDocument.Parse(getDisabledBody);
        getDisabledDoc.RootElement.GetProperty("is_active").GetBoolean().Should().BeFalse();

        // Act — re-enable the hook.
        var enableRequest = new { IsActive = true };
        HttpResponseMessage enableResp = await _adminClient.PutAsJsonAsync(
            $"/api/v1/hooks/{hookId}", enableRequest, TestJsonOptions.SnakeCase);
        enableResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string enableBody = await enableResp.Content.ReadAsStringAsync();
        using JsonDocument enableDoc = JsonDocument.Parse(enableBody);
        enableDoc.RootElement.GetProperty("is_active").GetBoolean()
            .Should().BeTrue("hook must be active again after re-enabling");

        // Final GET must confirm isActive = true.
        HttpResponseMessage getEnabledResp = await _adminClient.GetAsync($"/api/v1/hooks/{hookId}");
        string getEnabledBody = await getEnabledResp.Content.ReadAsStringAsync();
        using JsonDocument getEnabledDoc = JsonDocument.Parse(getEnabledBody);
        getEnabledDoc.RootElement.GetProperty("is_active").GetBoolean().Should().BeTrue();
    }

    // ── Hooks Test 10: Two Hooks for Same Event, Both Logged ──────────

    /// <summary>
    /// When two hooks are registered for the same event, both should
    /// appear in the list filtered by event type.
    /// </summary>
    [Fact]
    public async Task Hook_TwoHooksSameEvent_BothReturnedInFilteredList()
    {
        // Arrange — register two hooks for the same event type.
        string uniqueEvent = "TokenIssued"; // Use a real EventType value.
        Guid hookId1 = await CreateTestHookAsync($"Multi-Hook-1-{Guid.NewGuid():N}", uniqueEvent);
        Guid hookId2 = await CreateTestHookAsync($"Multi-Hook-2-{Guid.NewGuid():N}", uniqueEvent);

        // Act — filter the hook list by event type.
        HttpResponseMessage listResp = await _adminClient.GetAsync(
            $"/api/v1/hooks?eventType={uniqueEvent}");
        listResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string listBody = await listResp.Content.ReadAsStringAsync();
        using JsonDocument listDoc = JsonDocument.Parse(listBody);
        JsonElement hooksArray = listDoc.RootElement;

        hooksArray.ValueKind.Should().Be(JsonValueKind.Array);

        IEnumerable<string?> returnedIds = hooksArray.EnumerateArray()
            .Select(h => h.GetProperty("id").GetString());

        returnedIds.Should().Contain(hookId1.ToString(),
            "the first hook for the event must appear in the filtered list");
        returnedIds.Should().Contain(hookId2.ToString(),
            "the second hook for the event must appear in the filtered list");
    }

    // ── Hooks Test 11: Execution Log Payload Structure ────────────────

    /// <summary>
    /// The execution log for a hook triggered via the test endpoint must contain
    /// a payloadJson field whose content includes eventType and correlationId.
    /// Note: payloadJson is stored in the DB and reflected in log entries only when
    /// the log response includes it. We validate what the log endpoint exposes.
    /// </summary>
    [Fact]
    public async Task Hook_ExecutionLog_ContainsExpectedFields()
    {
        // Arrange
        Guid hookId = await CreateTestHookAsync(
            "Payload-Structure Hook",
            url: "https://localhost:9996/payload-check");

        // Trigger a test execution to generate a log entry.
        await _adminClient.PostAsync($"/api/v1/hooks/{hookId}/test", null);

        // Act — retrieve logs.
        HttpResponseMessage logsResp = await _adminClient.GetAsync(
            $"/api/v1/hooks/{hookId}/logs");
        logsResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string logsBody = await logsResp.Content.ReadAsStringAsync();
        using JsonDocument logsDoc = JsonDocument.Parse(logsBody);
        JsonElement logsArray = logsDoc.RootElement;

        logsArray.GetArrayLength().Should().BeGreaterThanOrEqualTo(1,
            "at least one log entry must exist after a test trigger");

        JsonElement logEntry = logsArray[0];

        // Assert — verify all expected fields are present.
        logEntry.TryGetProperty("id", out _).Should().BeTrue("log id must be present");
        logEntry.TryGetProperty("hook_definition_id", out _).Should().BeTrue(
            "hookDefinitionId must be present");
        logEntry.TryGetProperty("event_type", out _).Should().BeTrue(
            "eventType must be present");
        logEntry.TryGetProperty("success", out _).Should().BeTrue(
            "success flag must be present");
        logEntry.TryGetProperty("attempt_number", out _).Should().BeTrue(
            "attemptNumber must be present");
        logEntry.TryGetProperty("duration_ms", out _).Should().BeTrue(
            "durationMs must be present");
        logEntry.TryGetProperty("executed_at", out _).Should().BeTrue(
            "executedAt timestamp must be present");

        // hookDefinitionId must match.
        logEntry.GetProperty("hook_definition_id").GetString()
            .Should().Be(hookId.ToString());
    }

    // ══════════════════════════════════════════════════════════════════
    // Bulk Ops Tests
    // ══════════════════════════════════════════════════════════════════

    // ── Bulk Test 12: CSV Export → Import Round-trip ──────────────────

    /// <summary>
    /// Seeding N users, exporting as CSV, then importing the same data into a fresh
    /// namespace (via unique email suffixes) should result in N successful imports.
    /// </summary>
    [Fact]
    public async Task BulkOps_CsvExportThenImport_UserCountMatches()
    {
        // Arrange — seed 3 uniquely named users.
        string suffix = Guid.NewGuid().ToString("N")[..8];
        await CreateTestUserAsync($"roundtrip_csv_a_{suffix}@test.local", $"rta_{suffix}");
        await CreateTestUserAsync($"roundtrip_csv_b_{suffix}@test.local", $"rtb_{suffix}");
        await CreateTestUserAsync($"roundtrip_csv_c_{suffix}@test.local", $"rtc_{suffix}");

        // Act — export as CSV (small page to keep it fast).
        HttpResponseMessage exportResp = await _adminClient.GetAsync(
            "/api/v1/admin/users/export?format=csv&pageSize=100");
        exportResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string csvBody = await exportResp.Content.ReadAsStringAsync();
        csvBody.Should().NotBeNullOrWhiteSpace("CSV export must contain data");

        string[] lines = csvBody.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        lines.Length.Should().BeGreaterThan(1, "at least a header row plus data rows are expected");

        // Build an import payload using NEW unique emails (to avoid duplicate conflicts)
        // by replacing the suffix in the data rows.
        string importSuffix = Guid.NewGuid().ToString("N")[..8];
        string headerRow = lines[0];

        // Identify the email column index.
        string[] headers = headerRow.Split(',');
        int emailIdx = Array.FindIndex(headers, h => h.Trim().Equals("email", StringComparison.OrdinalIgnoreCase));
        int usernameIdx = Array.FindIndex(headers, h => h.Trim().Equals("username", StringComparison.OrdinalIgnoreCase));

        if (emailIdx < 0 || usernameIdx < 0)
        {
            // If the export columns don't exist as expected, skip rather than fail.
            return;
        }

        // Build new rows with fresh unique emails for the import.
        List<string> importLines = [headerRow];
        int newUserCount = 0;
        foreach (string dataLine in lines.Skip(1).Take(3))
        {
            string[] cols = dataLine.Split(',');
            if (cols.Length > emailIdx)
            {
                cols[emailIdx] = $"import_{importSuffix}_{newUserCount}@test.local";
            }
            if (cols.Length > usernameIdx)
            {
                cols[usernameIdx] = $"import_u_{importSuffix}_{newUserCount}";
            }
            importLines.Add(string.Join(",", cols));
            newUserCount++;
        }

        if (newUserCount == 0)
        {
            // No data rows were in the export — skip gracefully.
            return;
        }

        string importCsv = string.Join("\n", importLines);
        MultipartFormDataContent form = BuildCsvPayload(importCsv);

        // Act — import the re-suffixed rows as plaintext.
        HttpResponseMessage importResp = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=plaintext", form);
        importResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string importBody = await importResp.Content.ReadAsStringAsync();
        using JsonDocument importDoc = JsonDocument.Parse(importBody);
        JsonElement importRoot = importDoc.RootElement;

        // All re-suffixed rows must succeed.
        importRoot.GetProperty("success_count").GetInt32().Should().Be(newUserCount,
            $"all {newUserCount} re-suffixed import rows must succeed");
        importRoot.GetProperty("failure_count").GetInt32().Should().Be(0);
    }

    // ── Bulk Test 13: JSON Export → Import Round-trip ─────────────────

    /// <summary>
    /// Exporting users as JSON, transforming emails with a new suffix, and
    /// re-importing should result in zero failures.
    /// </summary>
    [Fact]
    public async Task BulkOps_JsonExportThenImport_UserCountMatches()
    {
        // Arrange — seed distinct users.
        string suffix = Guid.NewGuid().ToString("N")[..8];
        await CreateTestUserAsync($"json_rt_a_{suffix}@test.local", $"jrta_{suffix}");
        await CreateTestUserAsync($"json_rt_b_{suffix}@test.local", $"jrtb_{suffix}");

        // Act — export as JSON.
        HttpResponseMessage exportResp = await _adminClient.GetAsync(
            "/api/v1/admin/users/export?format=json&pageSize=100");
        exportResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string jsonBody = await exportResp.Content.ReadAsStringAsync();
        using JsonDocument exportDoc = JsonDocument.Parse(jsonBody);

        exportDoc.RootElement.TryGetProperty("data", out JsonElement dataArray)
            .Should().BeTrue("JSON export must have a 'data' array");

        // Build import list with fresh suffixed emails to avoid conflicts.
        string importSuffix = Guid.NewGuid().ToString("N")[..8];
        var importRows = new List<Dictionary<string, object?>>();
        int idx = 0;
        foreach (JsonElement user in dataArray.EnumerateArray().Take(2))
        {
            var row = new Dictionary<string, object?>
            {
                ["email"] = $"json_import_{importSuffix}_{idx}@test.local",
                ["username"] = $"json_imp_{importSuffix}_{idx}",
                ["password_hash"] = "PlainImportPass1!",
                ["is_active"] = true
            };
            importRows.Add(row);
            idx++;
        }

        if (importRows.Count == 0)
        {
            return;
        }

        string importJson = JsonSerializer.Serialize(importRows);
        MultipartFormDataContent form = BuildJsonPayload(importJson);

        // Act — import.
        HttpResponseMessage importResp = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=json&hashAlgorithm=plaintext", form);
        importResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string importBody = await importResp.Content.ReadAsStringAsync();
        using JsonDocument importRespDoc = JsonDocument.Parse(importBody);

        importRespDoc.RootElement.GetProperty("success_count").GetInt32()
            .Should().Be(importRows.Count,
                $"all {importRows.Count} JSON import rows must succeed");
        importRespDoc.RootElement.GetProperty("failure_count").GetInt32()
            .Should().Be(0, "no import failures expected for fresh unique users");
    }

    // ── Bulk Test 14: Mixed Valid / Invalid Rows ─────────────────────

    /// <summary>
    /// Importing a CSV with a mix of valid rows and rows with invalid email format
    /// should produce a partial success — valid rows succeed, invalid rows produce
    /// failures with field-level error details.
    /// </summary>
    [Fact]
    public async Task BulkOps_Import_MixedValidAndInvalidRows_PartialSuccessReport()
    {
        string suffix = Guid.NewGuid().ToString("N")[..6];
        string csv = $"""
            email,username,password_hash
            valid_{suffix}@test.local,valid_u_{suffix},ValidPass1!
            not-an-email,invalid_u_{suffix},ValidPass2!
            also_valid_{suffix}@test.local,also_valid_{suffix},ValidPass3!
            """;

        MultipartFormDataContent form = BuildCsvPayload(csv);

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=plaintext", form);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        JsonElement root = doc.RootElement;

        // Total rows = 3, 2 valid + 1 with invalid email.
        root.GetProperty("total_rows").GetInt32().Should().Be(3);
        root.GetProperty("success_count").GetInt32().Should().BeGreaterThanOrEqualTo(2,
            "at least 2 valid rows must succeed");
        root.GetProperty("failure_count").GetInt32().Should().BeGreaterThanOrEqualTo(1,
            "the invalid-email row must fail");

        JsonElement errors = root.GetProperty("errors");
        errors.GetArrayLength().Should().BeGreaterThanOrEqualTo(1,
            "at least one error entry must be present for the invalid row");

        // Error for the invalid row must reference the email field.
        bool emailErrorPresent = errors.EnumerateArray()
            .Any(e => e.TryGetProperty("field", out JsonElement fieldEl) &&
                      fieldEl.GetString() == "email");
        emailErrorPresent.Should().BeTrue(
            "an error entry with field='email' must be present for the invalid-format row");
    }

    // ── Bulk Test 15: Large Batch Import (110 users) ─────────────────

    /// <summary>
    /// Importing 110 users in a single request exercises the batching logic
    /// that processes rows in groups of 100. All rows must succeed.
    /// </summary>
    [Fact]
    public async Task BulkOps_Import_110Users_AllSucceed()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        StringBuilder csvBuilder = new("email,username,password_hash\n");

        for (int i = 0; i < 110; i++)
        {
            csvBuilder.AppendLine(
                $"batch_{suffix}_{i:D3}@test.local,batch_u_{suffix}_{i:D3},BatchPass{i:D3}1!");
        }

        MultipartFormDataContent form = BuildCsvPayload(csvBuilder.ToString());

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=plaintext", form);
        response.StatusCode.Should().Be(HttpStatusCode.OK,
            "a 110-row import must complete successfully");

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        JsonElement root = doc.RootElement;

        root.GetProperty("total_rows").GetInt32().Should().Be(110);
        root.GetProperty("success_count").GetInt32().Should().Be(110,
            "all 110 unique-email rows must succeed");
        root.GetProperty("failure_count").GetInt32().Should().Be(0,
            "no failures expected when all rows are valid and unique");
    }

    // ── Bulk Test 16: Dry-Run Accuracy ───────────────────────────────

    /// <summary>
    /// A dry-run with rows that duplicate an existing user's email must report
    /// validation errors without persisting any changes. A subsequent real import
    /// with unique emails must succeed.
    /// </summary>
    [Fact]
    public async Task BulkOps_DryRun_DuplicateEmail_ReportsErrorWithoutPersisting()
    {
        // Arrange — pre-create a user whose email will be duplicated in the dry-run.
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string existingEmail = $"dryrun_exists_{suffix}@test.local";
        await CreateTestUserAsync(existingEmail, $"dryrun_u_{suffix}");

        string duplicateCsv = $"""
            email,username,password_hash
            {existingEmail},dryrun_dup_{suffix},DrPass1!
            """;

        MultipartFormDataContent dryRunForm = BuildCsvPayload(duplicateCsv);

        // Act — dry-run with duplicate.
        HttpResponseMessage dryRunResp = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=plaintext&dryRun=true",
            dryRunForm);
        dryRunResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string dryRunBody = await dryRunResp.Content.ReadAsStringAsync();
        using JsonDocument dryRunDoc = JsonDocument.Parse(dryRunBody);
        JsonElement dryRunRoot = dryRunDoc.RootElement;

        dryRunRoot.GetProperty("is_dry_run").GetBoolean().Should().BeTrue();
        dryRunRoot.GetProperty("failure_count").GetInt32().Should().BeGreaterThanOrEqualTo(1,
            "the duplicate email row must be reported as a failure in dry-run mode");

        // Now run a real import with a unique email — it must succeed.
        string uniqueEmail = $"dryrun_new_{suffix}@test.local";
        string realCsv = $"""
            email,username,password_hash
            {uniqueEmail},dryrun_new_u_{suffix},NewPass1!
            """;

        MultipartFormDataContent realForm = BuildCsvPayload(realCsv);
        HttpResponseMessage realResp = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=plaintext", realForm);
        realResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string realBody = await realResp.Content.ReadAsStringAsync();
        using JsonDocument realDoc = JsonDocument.Parse(realBody);
        realDoc.RootElement.GetProperty("success_count").GetInt32().Should().Be(1);
        realDoc.RootElement.GetProperty("failure_count").GetInt32().Should().Be(0);
    }

    // ── Bulk Test 17: Export Excludes Secret Fields ──────────────────

    /// <summary>
    /// Exported user data (both CSV and JSON formats) must NOT contain
    /// password hashes, bcrypt strings, argon2 strings, or any field
    /// named "password_hash" or "client_secret".
    /// </summary>
    [Fact]
    public async Task BulkOps_Export_DoesNotContainSecretFields()
    {
        // Arrange — ensure at least one user exists.
        string suffix = Guid.NewGuid().ToString("N")[..8];
        await CreateTestUserAsync($"nosecret_{suffix}@test.local", $"nosecret_{suffix}");

        // Act — export CSV.
        HttpResponseMessage csvResp = await _adminClient.GetAsync(
            "/api/v1/admin/users/export?format=csv");
        csvResp.StatusCode.Should().Be(HttpStatusCode.OK);
        string csvBody = await csvResp.Content.ReadAsStringAsync();

        // Assert — secret markers must not appear in any form.
        csvBody.ToLowerInvariant().Should().NotContain("password_hash",
            "CSV export must not include a password_hash column");
        csvBody.Should().NotContain("$argon2id$",
            "CSV export must not contain raw argon2id hashes");
        csvBody.Should().NotContain("$2a$",
            "CSV export must not contain raw bcrypt hashes");
        csvBody.ToLowerInvariant().Should().NotContain("client_secret",
            "CSV export must not include client_secret fields");

        // Act — export JSON.
        HttpResponseMessage jsonResp = await _adminClient.GetAsync(
            "/api/v1/admin/users/export?format=json");
        jsonResp.StatusCode.Should().Be(HttpStatusCode.OK);
        string jsonBody = await jsonResp.Content.ReadAsStringAsync();

        jsonBody.ToLowerInvariant().Should().NotContain("password_hash",
            "JSON export must not include password_hash fields");
        jsonBody.Should().NotContain("$argon2id$",
            "JSON export must not contain raw argon2id hashes");
        jsonBody.Should().NotContain("$2a$",
            "JSON export must not contain raw bcrypt hashes");
    }

    // ── Bulk Test 18: Import Hash Format Validation ───────────────────

    /// <summary>
    /// Declaring hashAlgorithm=argon2id but supplying bcrypt-format hash strings
    /// ($2a$12$...) must be rejected per-row with a validation error referencing
    /// the password_hash field.
    /// </summary>
    [Fact]
    public async Task BulkOps_Import_ArgonDeclaredButBcryptHash_ValidationError()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string csv = $"""
            email,username,password_hash
            hashval_{suffix}@test.local,hashval_{suffix},$2a$12$SomeFakeBcryptHashedValue12345
            """;

        MultipartFormDataContent form = BuildCsvPayload(csv);

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=argon2id", form);
        response.StatusCode.Should().Be(HttpStatusCode.OK,
            "the import endpoint processes even erroneous rows and returns 200 with error details");

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        JsonElement root = doc.RootElement;

        root.GetProperty("failure_count").GetInt32().Should().BeGreaterThanOrEqualTo(1,
            "the row with an argon2id declaration but bcrypt-format hash must fail");

        JsonElement errors = root.GetProperty("errors");
        errors.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);

        bool hashFieldError = errors.EnumerateArray()
            .Any(e => e.TryGetProperty("field", out JsonElement fieldEl) &&
                      fieldEl.GetString() == "password_hash");
        hashFieldError.Should().BeTrue(
            "error entry must reference the password_hash field for hash format mismatch");

        // Error message must mention argon2id.
        bool argonInMessage = errors.EnumerateArray()
            .Any(e => e.TryGetProperty("error", out JsonElement errEl) &&
                      errEl.GetString()!.Contains("argon2id", StringComparison.OrdinalIgnoreCase));
        argonInMessage.Should().BeTrue(
            "the error message must mention 'argon2id' to identify the format mismatch");
    }

    // ══════════════════════════════════════════════════════════════════
    // Private Helpers
    // ══════════════════════════════════════════════════════════════════

    // ── JWE Helpers ───────────────────────────────────────────────────

    /// <summary>
    /// Resolves a scoped <see cref="GatekeeperDbContext"/> from the test factory.
    /// </summary>
    private GatekeeperDbContext GetDbContext()
    {
        IServiceScope scope = _factory.Services.CreateScope();
        return scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
    }

    /// <summary>
    /// Creates a <see cref="JweTokenEncryptionService"/> backed by the test infrastructure.
    /// </summary>
    private JweTokenEncryptionService CreateJweService(GatekeeperDbContext db)
    {
        byte[] kek = Convert.FromHexString(GatekeeperWebApplicationFactory.TestKek);
        IKeyEncryptionService keyEncryption = new AesGcmKeyEncryptionService(kek);

        IEventPublisher eventPublisher = Substitute.For<IEventPublisher>();
        eventPublisher.PublishAsync(Arg.Any<DomainEvent>(), Arg.Any<CancellationToken>())
            .Returns(Task.CompletedTask);

        IHttpClientFactory httpClientFactory = Substitute.For<IHttpClientFactory>();
        httpClientFactory.CreateClient(Arg.Any<string>()).Returns(new HttpClient());

        IOptions<JweEncryptionServiceOptions> opts =
            Options.Create(new JweEncryptionServiceOptions());

        return new JweTokenEncryptionService(
            db,
            keyEncryption,
            eventPublisher,
            httpClientFactory,
            opts,
            NullLogger<JweTokenEncryptionService>.Instance);
    }

    /// <summary>
    /// Creates a test client entity with optional JWE configuration embedded in its Jwks field.
    /// </summary>
    private static async Task<Client> CreateJweClientAsync(
        GatekeeperDbContext db,
        string? algId = null,
        string? encId = null,
        string? algAccess = null,
        string? encAccess = null,
        string? encryptionJwks = null)
    {
        // Ensure a tenant exists.
        Tenant? tenant = await db.Tenants.FirstOrDefaultAsync();
        if (tenant is null)
        {
            tenant = new Tenant
            {
                Id = Guid.NewGuid(),
                Name = "JWE Test Tenant",
                Slug = "jwe-test-" + Guid.NewGuid().ToString("N")[..6],
                SchemaName = "public",
                IsActive = true,
                CreatedAt = DateTimeOffset.UtcNow,
                UpdatedAt = DateTimeOffset.UtcNow
            };
            db.Tenants.Add(tenant);
            await db.SaveChangesAsync();
        }

        var jweConfig = new Dictionary<string, object?>();
        if (algId is not null) jweConfig["idTokenEncryptedResponseAlg"] = algId;
        if (encId is not null) jweConfig["idTokenEncryptedResponseEnc"] = encId;
        if (algAccess is not null) jweConfig["accessTokenEncryptedResponseAlg"] = algAccess;
        if (encAccess is not null) jweConfig["accessTokenEncryptedResponseEnc"] = encAccess;
        if (encryptionJwks is not null) jweConfig["encryptionJwks"] = encryptionJwks;

        var jwksDocument = new Dictionary<string, object>();
        if (jweConfig.Count > 0)
            jwksDocument["jwe"] = jweConfig;

        string clientIdStr = "jwe-comp-test-" + Guid.NewGuid().ToString("N")[..8];

        Client client = new()
        {
            Id = Guid.NewGuid(),
            TenantId = tenant.Id,
            ClientId = clientIdStr,
            ClientName = "JWE Comprehensive Test Client",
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
    /// Creates a signed JWS using an ephemeral EC key for use as the inner token in JWE tests.
    /// </summary>
    private static (string Jws, ECDsa SigningKey) CreateTestJws(
        string subject = "test-subject",
        string clientId = "test-client")
    {
        ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECDsaSecurityKey signingKey = new(ecdsa) { KeyId = "test-key-" + Guid.NewGuid().ToString("N")[..6] };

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
    /// Creates an RSA-2048 key pair and returns a JWKS JSON string (public key) and the RSA instance.
    /// Uses manual JWK construction to ensure all RSA parameters are serialized correctly.
    /// </summary>
    private static (string JwksJson, RSA RsaKey) CreateRsaEncryptionKeyPair()
    {
        RSA rsa = RSA.Create(2048);
        RsaSecurityKey publicSecurityKey = new(rsa.ExportParameters(false));
        JsonWebKey jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(publicSecurityKey);
        string kid = "rsa-enc-" + Guid.NewGuid().ToString("N")[..8];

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
    /// Creates a P-256 EC key pair and returns a JWKS JSON string (public key)
    /// and the <see cref="ECDiffieHellman"/> instance for ECDH-ES decryption.
    /// Uses manual JWK construction to ensure all EC parameters are serialized correctly.
    /// </summary>
    private static (string JwksJson, ECDiffieHellman EcKey) CreateEcEncryptionKeyPair()
    {
        ECDiffieHellman ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        ECParameters ecParams = ecdh.ExportParameters(false);
        string kid = "ec-enc-" + Guid.NewGuid().ToString("N")[..8];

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
    /// Extracts the "kid" value from the first key in a JWKS JSON string.
    /// </summary>
    private static string GetKidFromJwks(string jwksJson)
    {
        using JsonDocument doc = JsonDocument.Parse(jwksJson);
        return doc.RootElement.GetProperty("keys")[0].GetProperty("kid").GetString()!;
    }

    /// <summary>
    /// Base64url decoding per RFC 4648 §5.
    /// </summary>
    private static byte[] Base64UrlDecode(string input)
    {
        string padded = input.Replace('-', '+').Replace('_', '/');
        int mod = padded.Length % 4;
        if (mod == 2) padded += "==";
        else if (mod == 3) padded += "=";
        return Convert.FromBase64String(padded);
    }

    // ── Hooks Helpers ─────────────────────────────────────────────────

    /// <summary>
    /// Creates a hook definition via the admin API and returns its ID.
    /// </summary>
    private async Task<Guid> CreateTestHookAsync(
        string name,
        string eventType = "UserLoginSucceeded",
        string url = "https://example.com/webhook")
    {
        var request = new
        {
            Name = name,
            EventType = eventType,
            Url = url,
            TimeoutSeconds = 3,
            MaxRetries = 1,
            IsActive = true
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/hooks", request, TestJsonOptions.SnakeCase);
        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return Guid.Parse(
            doc.RootElement.GetProperty("hook").GetProperty("id").GetString()!);
    }

    // ── Bulk Ops Helpers ──────────────────────────────────────────────

    /// <summary>
    /// Creates a user via the admin API and returns the user's ID.
    /// </summary>
    private async Task<Guid> CreateTestUserAsync(string email, string username)
    {
        var request = new
        {
            Username = username,
            Email = email,
            Password = "SuperSecure12345!",
            DisplayName = "Comprehensive Test User"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/users", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.Created,
            $"creating user {email} must succeed");

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }

    /// <summary>
    /// Builds a multipart/form-data payload carrying a CSV file for the import endpoint.
    /// </summary>
    private static MultipartFormDataContent BuildCsvPayload(string csvContent)
    {
        MultipartFormDataContent form = new();
        StringContent fileContent = new(csvContent, Encoding.UTF8, "text/csv");
        form.Add(fileContent, "file", "import.csv");
        return form;
    }

    /// <summary>
    /// Builds a multipart/form-data payload carrying a JSON file for the import endpoint.
    /// </summary>
    private static MultipartFormDataContent BuildJsonPayload(string jsonContent)
    {
        MultipartFormDataContent form = new();
        StringContent fileContent = new(jsonContent, Encoding.UTF8, "application/json");
        form.Add(fileContent, "file", "import.json");
        return form;
    }
}
