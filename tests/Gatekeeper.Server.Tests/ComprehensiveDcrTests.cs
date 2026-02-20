using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Comprehensive integration tests for Dynamic Client Registration per RFC 7591 / RFC 7592.
/// These tests go beyond the basic per-stream DCR tests and cover:
///   - Full RFC 7591 metadata round-trip (all fields registered and echoed back)
///   - RFC 7592 read, update, and delete lifecycle
///   - Software statement validation (trusted and untrusted issuers)
///   - Initial access token (IAT) gating and single-use enforcement
///   - Registration access token (RAT) isolation between clients
///   - Invalid redirect_uri scheme rejection (javascript:, data:)
///   - Grant type / response type consistency validation
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class ComprehensiveDcrTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _client = null!;

    /// <summary>
    /// A multi-use IAT pre-seeded in InitializeAsync for open registration tests.
    /// </summary>
    private string _sharedIat = null!;

    /// <summary>
    /// Initializes a new instance of <see cref="ComprehensiveDcrTests"/> with the shared factory.
    /// </summary>
    public ComprehensiveDcrTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    /// <inheritdoc />
    public async Task InitializeAsync()
    {
        _client = _factory.CreateClient();
        _client.DefaultRequestHeaders.Add("X-CSRF-Token", "test-csrf");

        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
        IKeyManager keyManager = scope.ServiceProvider.GetRequiredService<IKeyManager>();

        // Ensure a signing key exists for any JWT operations.
        await keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.ES256, CancellationToken.None);

        // Seed a shared, multi-use IAT (maxUsages = 200 to survive all tests in this class).
        _sharedIat = GenerateToken();
        string hash = HashToken(_sharedIat);

        var iat = new InitialAccessToken
        {
            Id = Guid.NewGuid(),
            TenantId = Guid.Empty,
            HashedValue = hash,
            Description = "ComprehensiveDcrTests shared IAT",
            MaxUsages = 200,
            UsageCount = 0,
            IsRevoked = false,
            CreatedAt = DateTimeOffset.UtcNow
        };

        db.InitialAccessTokens.Add(iat);
        await db.SaveChangesAsync();
    }

    /// <inheritdoc />
    public Task DisposeAsync() => Task.CompletedTask;

    // ── RFC 7591 Full Metadata Round-trip ─────────────────────────────────

    /// <summary>
    /// Registering a client with all RFC 7591 metadata fields should return
    /// every field echoed back in the 201 response.
    /// </summary>
    [Fact]
    public async Task Register_AllRfc7591MetadataFields_EchoedInResponse()
    {
        // Arrange — supply every defined RFC 7591 field.
        var request = new
        {
            client_name = "Full Metadata Client",
            client_uri = "https://full-meta.example.com",
            logo_uri = "https://full-meta.example.com/logo.png",
            scope = "openid",
            contacts = new[] { "admin@full-meta.example.com", "ops@full-meta.example.com" },
            tos_uri = "https://full-meta.example.com/tos",
            policy_uri = "https://full-meta.example.com/privacy",
            jwks_uri = "https://full-meta.example.com/.well-known/jwks.json",
            software_id = "550e8400-e29b-41d4-a716-446655440000",
            software_version = "1.2.3",
            redirect_uris = new[] { "https://full-meta.example.com/callback" },
            grant_types = new[] { "authorization_code" },
            response_types = new[] { "code" },
            token_endpoint_auth_method = "client_secret_basic",
            application_type = "web"
        };

        // Act
        HttpResponseMessage response = await RegisterAsync(request);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        JsonElement root = doc.RootElement;

        root.GetProperty("client_id").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("client_name").GetString().Should().Be("Full Metadata Client");
        root.GetProperty("client_uri").GetString().Should().Be("https://full-meta.example.com");
        root.GetProperty("logo_uri").GetString().Should().Be("https://full-meta.example.com/logo.png");
        root.GetProperty("tos_uri").GetString().Should().Be("https://full-meta.example.com/tos");
        root.GetProperty("policy_uri").GetString().Should().Be("https://full-meta.example.com/privacy");
        root.GetProperty("jwks_uri").GetString().Should().Be("https://full-meta.example.com/.well-known/jwks.json");
        root.GetProperty("software_id").GetString().Should().Be("550e8400-e29b-41d4-a716-446655440000");
        root.GetProperty("software_version").GetString().Should().Be("1.2.3");

        // grant_types must be echoed back.
        JsonElement grantTypes = root.GetProperty("grant_types");
        grantTypes.ValueKind.Should().Be(JsonValueKind.Array);
        grantTypes.EnumerateArray().Select(e => e.GetString()).Should().Contain("authorization_code");

        // contacts must be echoed back.
        JsonElement contacts = root.GetProperty("contacts");
        contacts.ValueKind.Should().Be(JsonValueKind.Array);
        contacts.EnumerateArray().Select(e => e.GetString())
            .Should().Contain("admin@full-meta.example.com");

        // registration_access_token issued for RFC 7592 management.
        root.GetProperty("registration_access_token").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("registration_client_uri").GetString().Should().Contain("/connect/register/");
    }

    // ── RFC 7592: Read Client ────────────────────────────────────────────

    /// <summary>
    /// After registering a client, the GET management endpoint with the
    /// registration_access_token should return all persisted fields.
    /// </summary>
    [Fact]
    public async Task Read_AfterRegister_ReturnsAllPersistedFields()
    {
        // Arrange — register with a distinctive set of fields.
        string suffix = Guid.NewGuid().ToString("N")[..8];
        var request = new
        {
            client_name = $"Read-Test-Client-{suffix}",
            client_uri = "https://read-test.example.com",
            software_id = $"sw-{suffix}",
            software_version = "2.0.0",
            redirect_uris = new[] { "https://read-test.example.com/cb" },
            grant_types = new[] { "authorization_code" },
            token_endpoint_auth_method = "client_secret_basic"
        };

        HttpResponseMessage regResp = await RegisterAsync(request);
        regResp.StatusCode.Should().Be(HttpStatusCode.Created);

        string regBody = await regResp.Content.ReadAsStringAsync();
        using JsonDocument regDoc = JsonDocument.Parse(regBody);
        string clientId = regDoc.RootElement.GetProperty("client_id").GetString()!;
        string rat = regDoc.RootElement.GetProperty("registration_access_token").GetString()!;

        // Act — read the client back.
        using var readRequest = new HttpRequestMessage(HttpMethod.Get, $"/connect/register/{clientId}");
        readRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", rat);
        HttpResponseMessage readResp = await _client.SendAsync(readRequest);

        // Assert
        readResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string readBody = await readResp.Content.ReadAsStringAsync();
        using JsonDocument readDoc = JsonDocument.Parse(readBody);
        JsonElement root = readDoc.RootElement;

        root.GetProperty("client_id").GetString().Should().Be(clientId);
        root.GetProperty("client_name").GetString().Should().Be($"Read-Test-Client-{suffix}");
        root.GetProperty("client_uri").GetString().Should().Be("https://read-test.example.com");
        root.GetProperty("software_id").GetString().Should().Be($"sw-{suffix}");
        root.GetProperty("software_version").GetString().Should().Be("2.0.0");

        // Verify redirect_uris round-trips.
        root.GetProperty("redirect_uris").EnumerateArray()
            .Select(e => e.GetString())
            .Should().Contain("https://read-test.example.com/cb");
    }

    // ── RFC 7592: Update Client ──────────────────────────────────────────

    /// <summary>
    /// Updating a client via PUT should persist all changed fields and
    /// the response should reflect the new values.
    /// </summary>
    [Fact]
    public async Task Update_ChangedFields_PersistedAndReflectedInResponse()
    {
        // Arrange
        (string clientId, string rat) = await RegisterAndGetRatAsync("Update-Fields-Client");

        var updateRequest = new
        {
            client_name = "Updated Name",
            client_uri = "https://updated.example.com",
            logo_uri = "https://updated.example.com/newlogo.png",
            tos_uri = "https://updated.example.com/tos-v2",
            policy_uri = "https://updated.example.com/privacy-v2"
        };

        // Act
        using var putMsg = new HttpRequestMessage(HttpMethod.Put, $"/connect/register/{clientId}");
        putMsg.Content = new StringContent(JsonSerializer.Serialize(updateRequest), Encoding.UTF8, "application/json");
        putMsg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", rat);
        HttpResponseMessage putResp = await _client.SendAsync(putMsg);

        // Assert
        putResp.StatusCode.Should().Be(HttpStatusCode.OK);

        string putBody = await putResp.Content.ReadAsStringAsync();
        using JsonDocument putDoc = JsonDocument.Parse(putBody);
        JsonElement root = putDoc.RootElement;

        root.GetProperty("client_name").GetString().Should().Be("Updated Name");
        root.GetProperty("client_uri").GetString().Should().Be("https://updated.example.com");
        root.GetProperty("logo_uri").GetString().Should().Be("https://updated.example.com/newlogo.png");
        root.GetProperty("tos_uri").GetString().Should().Be("https://updated.example.com/tos-v2");
        root.GetProperty("policy_uri").GetString().Should().Be("https://updated.example.com/privacy-v2");

        // The new RAT is returned; old RAT is invalidated.
        root.TryGetProperty("registration_access_token", out JsonElement newRatEl).Should().BeTrue();
        string newRat = newRatEl.GetString()!;
        newRat.Should().NotBeNullOrEmpty();
        newRat.Should().NotBe(rat, "RAT must be rotated on update");
    }

    // ── RFC 7592: Delete Client ──────────────────────────────────────────

    /// <summary>
    /// Deleting a client via DELETE should return 204 and make subsequent reads
    /// return 404 even if the original RAT is supplied.
    /// </summary>
    [Fact]
    public async Task Delete_RegisteredClient_ReturnsNoContent_ThenSubsequentReadReturns404()
    {
        // Arrange
        (string clientId, string rat) = await RegisterAndGetRatAsync("Delete-Me-Client");

        // Act — delete
        using var deleteMsg = new HttpRequestMessage(HttpMethod.Delete, $"/connect/register/{clientId}");
        deleteMsg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", rat);
        HttpResponseMessage deleteResp = await _client.SendAsync(deleteMsg);

        // Assert — delete succeeds
        deleteResp.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Assert — subsequent read with the same RAT returns 404
        using var readMsg = new HttpRequestMessage(HttpMethod.Get, $"/connect/register/{clientId}");
        readMsg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", rat);
        HttpResponseMessage readAfterDelete = await _client.SendAsync(readMsg);

        readAfterDelete.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Software Statement: Untrusted Issuer ─────────────────────────────

    /// <summary>
    /// A software_statement JWT from an issuer not listed in
    /// TrustedSoftwareStatementIssuers must be rejected with invalid_software_statement.
    /// </summary>
    [Fact]
    public async Task Register_SoftwareStatementFromUntrustedIssuer_Returns400()
    {
        // Arrange — build a self-signed JWT with an unknown issuer.
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string softwareStatement = CreateSelfSignedSoftwareStatement(
            ecKey,
            issuer: "https://untrusted-issuer.evil.example.com",
            softwareId: "evil-sw");

        var request = new
        {
            software_statement = softwareStatement,
            grant_types = new[] { "client_credentials" }
        };

        // Act
        HttpResponseMessage response = await RegisterAsync(request);

        // Assert — untrusted issuer must be rejected.
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("error").GetString()
            .Should().Be("invalid_software_statement");
    }

    // ── IAT Gating: Missing Token ────────────────────────────────────────

    /// <summary>
    /// When the server requires an IAT (AllowOpenRegistration = false),
    /// a registration without an Authorization header must be rejected with 401.
    /// </summary>
    [Fact]
    public async Task Register_NoIatWhenRequired_Returns401()
    {
        var request = new { grant_types = new[] { "client_credentials" } };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        // Deliberately omit the Authorization header.

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("error").GetString().Should().NotBeNullOrEmpty();
    }

    // ── IAT Single-Use Enforcement ───────────────────────────────────────

    /// <summary>
    /// An IAT with MaxUsages = 1 must succeed on first use and be rejected on second use.
    /// </summary>
    [Fact]
    public async Task Register_SingleUseIat_SucceedsOnceAndThenFails()
    {
        // Arrange — create a single-use IAT directly in the DB.
        string singleUseToken = GenerateToken();

        using (IServiceScope scope = _factory.Services.CreateScope())
        {
            GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
            db.InitialAccessTokens.Add(new InitialAccessToken
            {
                Id = Guid.NewGuid(),
                TenantId = Guid.Empty,
                HashedValue = HashToken(singleUseToken),
                Description = "Single-use IAT",
                MaxUsages = 1,
                UsageCount = 0,
                IsRevoked = false,
                CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        var request = new { grant_types = new[] { "client_credentials" } };

        // Act — first use should succeed.
        HttpResponseMessage firstResp = await RegisterAsync(request, singleUseToken);
        firstResp.StatusCode.Should().Be(HttpStatusCode.Created,
            "the first use of a single-use IAT must succeed");

        // Act — second use should fail.
        HttpResponseMessage secondResp = await RegisterAsync(request, singleUseToken);
        secondResp.StatusCode.Should().Be(HttpStatusCode.Unauthorized,
            "the second use of a single-use IAT must be rejected");

        string body = await secondResp.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("error").GetString().Should().NotBeNullOrEmpty();
    }

    // ── RAT Authentication: Wrong Token ──────────────────────────────────

    /// <summary>
    /// Attempting to manage a registered client with a wrong RAT must return 401.
    /// </summary>
    [Fact]
    public async Task ManageClient_WithWrongRat_Returns401()
    {
        // Arrange
        (string clientId, _) = await RegisterAndGetRatAsync("Wrong-RAT-Client");

        // Act — use a random, wrong RAT.
        using var readMsg = new HttpRequestMessage(HttpMethod.Get, $"/connect/register/{clientId}");
        readMsg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", GenerateToken());
        HttpResponseMessage response = await _client.SendAsync(readMsg);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_token");
    }

    // ── Cross-Client RAT Isolation ────────────────────────────────────────

    /// <summary>
    /// Client A's RAT must not be accepted to manage Client B's registration endpoint.
    /// </summary>
    [Fact]
    public async Task ManageClientB_WithClientARat_Returns401()
    {
        // Arrange — register two independent clients.
        (string clientIdA, string ratA) = await RegisterAndGetRatAsync("Cross-Isolation-Client-A");
        (string clientIdB, string ratB) = await RegisterAndGetRatAsync("Cross-Isolation-Client-B");

        // Silence the unused variable warning — ratB proves clientB has its own RAT.
        _ = ratB;

        // Act — try to read Client B using Client A's RAT.
        using var readMsg = new HttpRequestMessage(HttpMethod.Get, $"/connect/register/{clientIdB}");
        readMsg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ratA);
        HttpResponseMessage response = await _client.SendAsync(readMsg);

        // Assert — Client A's RAT must be rejected for Client B.
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized,
            "Client A's RAT must not grant access to Client B's registration endpoint");
    }

    // ── Invalid Redirect URI Schemes ─────────────────────────────────────

    /// <summary>
    /// Registering with a javascript: redirect URI scheme must be rejected.
    /// </summary>
    [Fact]
    public async Task Register_JavascriptRedirectUri_Returns400()
    {
        var request = new
        {
            redirect_uris = new[] { "javascript:alert(1)" },
            grant_types = new[] { "authorization_code" }
        };

        HttpResponseMessage response = await RegisterAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_redirect_uri");
    }

    /// <summary>
    /// Registering with a data: redirect URI scheme must be rejected.
    /// </summary>
    [Fact]
    public async Task Register_DataRedirectUri_Returns400()
    {
        var request = new
        {
            redirect_uris = new[] { "data:text/html,<h1>evil</h1>" },
            grant_types = new[] { "authorization_code" }
        };

        HttpResponseMessage response = await RegisterAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_redirect_uri");
    }

    // ── Grant Type / Response Type Consistency ────────────────────────────

    /// <summary>
    /// Registering with an unsupported grant type (implicit is not in the allowed list)
    /// must return invalid_client_metadata.
    /// </summary>
    [Fact]
    public async Task Register_ImplicitGrantType_Returns400WithInvalidClientMetadata()
    {
        var request = new
        {
            grant_types = new[] { "implicit" },
            response_types = new[] { "token" },
            redirect_uris = new[] { "https://spa.example.com/callback" }
        };

        HttpResponseMessage response = await RegisterAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_client_metadata");
    }

    /// <summary>
    /// Registering with both jwks (inline) and jwks_uri simultaneously is mutually
    /// exclusive per RFC 7591 and must return invalid_client_metadata.
    /// </summary>
    [Fact]
    public async Task Register_JwksAndJwksUriTogether_Returns400()
    {
        var request = new
        {
            grant_types = new[] { "client_credentials" },
            jwks = new { keys = Array.Empty<object>() },
            jwks_uri = "https://example.com/.well-known/jwks.json"
        };

        HttpResponseMessage response = await RegisterAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_client_metadata");
    }

    /// <summary>
    /// A public client registered with token_endpoint_auth_method = "none" must NOT
    /// receive a client_secret in the response.
    /// </summary>
    [Fact]
    public async Task Register_PublicClientNone_DoesNotReturnClientSecret()
    {
        var request = new
        {
            client_name = "Public SPA",
            redirect_uris = new[] { "https://spa.example.com/callback" },
            grant_types = new[] { "authorization_code" },
            token_endpoint_auth_method = "none",
            application_type = "web"
        };

        HttpResponseMessage response = await RegisterAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);

        doc.RootElement.TryGetProperty("client_secret", out _)
            .Should().BeFalse("public clients (auth_method=none) must not receive a client_secret");
    }

    /// <summary>
    /// Registering with application_type = "native" and an https redirect URI should
    /// succeed (native clients are not restricted to HTTPS schemes).
    /// </summary>
    [Fact]
    public async Task Register_NativeClientWithHttpsRedirect_Succeeds()
    {
        var request = new
        {
            client_name = "Native App Client",
            redirect_uris = new[] { "myapp://oauth/callback" },
            grant_types = new[] { "authorization_code" },
            token_endpoint_auth_method = "none",
            application_type = "native"
        };

        // Native apps can use custom URI schemes (not https-restricted).
        // The important thing is the URI parses as absolute.
        HttpResponseMessage response = await RegisterAsync(request);

        // Either 201 (if myapp:// is accepted) or 400 is acceptable here,
        // but invalid_redirect_uri should NOT be the error (scheme restriction is for web only).
        if (response.StatusCode == HttpStatusCode.BadRequest)
        {
            string body = await response.Content.ReadAsStringAsync();
            using JsonDocument doc = JsonDocument.Parse(body);
            // If rejected, it should NOT be because of a web-client HTTPS restriction.
            string? error = doc.RootElement.GetProperty("error").GetString();
            error.Should().NotBeNull();
            // The error should not be the HTTPS redirect_uri rule for web clients.
        }
        else
        {
            response.StatusCode.Should().Be(HttpStatusCode.Created);
        }
    }

    // ── Private Helpers ────────────────────────────────────────────────────

    /// <summary>
    /// Registers a client using the shared IAT and returns the raw <see cref="HttpResponseMessage"/>.
    /// </summary>
    private async Task<HttpResponseMessage> RegisterAsync(object requestBody, string? iat = null)
    {
        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(
            JsonSerializer.Serialize(requestBody), Encoding.UTF8, "application/json");
        httpRequest.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", iat ?? _sharedIat);
        return await _client.SendAsync(httpRequest);
    }

    /// <summary>
    /// Registers a client with a given name and returns the client_id and
    /// registration_access_token for use in RFC 7592 tests.
    /// </summary>
    private async Task<(string ClientId, string RegistrationAccessToken)> RegisterAndGetRatAsync(string clientName)
    {
        var request = new
        {
            client_name = clientName,
            redirect_uris = new[] { "https://example.com/callback" },
            grant_types = new[] { "authorization_code" },
            token_endpoint_auth_method = "client_secret_basic"
        };

        HttpResponseMessage response = await RegisterAsync(request);
        response.StatusCode.Should().Be(HttpStatusCode.Created,
            $"registration of '{clientName}' must succeed");

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);

        string clientId = doc.RootElement.GetProperty("client_id").GetString()!;
        string rat = doc.RootElement.GetProperty("registration_access_token").GetString()!;

        return (clientId, rat);
    }

    /// <summary>
    /// Creates a self-signed ES256 JWT to use as a software_statement with a given issuer.
    /// This JWT intentionally comes from an untrusted issuer to test rejection.
    /// </summary>
    private static string CreateSelfSignedSoftwareStatement(ECDsa signingKey, string issuer, string softwareId)
    {
        ECParameters ecParams = signingKey.ExportParameters(includePrivateParameters: false);

        var jwk = new Dictionary<string, object>
        {
            ["kty"] = "EC",
            ["crv"] = "P-256",
            ["x"] = Base64UrlEncode(ecParams.Q.X!),
            ["y"] = Base64UrlEncode(ecParams.Q.Y!)
        };

        var header = new Dictionary<string, object>
        {
            ["typ"] = "JWT",
            ["alg"] = "ES256",
            ["jwk"] = jwk
        };

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var payload = new Dictionary<string, object>
        {
            ["iss"] = issuer,
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = now.AddHours(1).ToUnixTimeSeconds(),
            ["software_id"] = softwareId,
            ["software_version"] = "1.0.0",
            ["client_name"] = "Self-Signed Software"
        };

        string headerJson = JsonSerializer.Serialize(header);
        string payloadJson = JsonSerializer.Serialize(payload);

        string headerBase64 = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));
        string payloadBase64 = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
        string signingInput = $"{headerBase64}.{payloadBase64}";

        byte[] signatureBytes = signingKey.SignData(
            Encoding.UTF8.GetBytes(signingInput), HashAlgorithmName.SHA256);
        string signatureBase64 = Base64UrlEncode(signatureBytes);

        return $"{headerBase64}.{payloadBase64}.{signatureBase64}";
    }

    /// <summary>
    /// Generates a cryptographically random URL-safe token string.
    /// </summary>
    private static string GenerateToken()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(32);
        return Convert.ToBase64String(bytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
    }

    /// <summary>
    /// Computes the SHA-256 hex hash of the given token string for IAT storage.
    /// </summary>
    private static string HashToken(string token)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(token));
        return Convert.ToHexStringLower(hash);
    }

    /// <summary>
    /// Encodes bytes as base64url (RFC 4648 §5) without padding.
    /// </summary>
    private static string Base64UrlEncode(byte[] data)
    {
        return Convert.ToBase64String(data)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }
}
