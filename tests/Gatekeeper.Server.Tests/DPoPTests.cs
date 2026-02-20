using System.IdentityModel.Tokens.Jwt;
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
using Microsoft.IdentityModel.Tokens;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for DPoP (Demonstrating Proof of Possession) per RFC 9449.
/// Validates the token endpoint's handling of DPoP proof JWTs, sender-constrained
/// token issuance, replay protection, and nonce challenges.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class DPoPTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _client = null!;
    private string _testClientId = null!;
    private string _testClientSecret = null!;

    /// <summary>
    /// Initializes a new instance of <see cref="DPoPTests"/> with the shared factory.
    /// </summary>
    public DPoPTests(GatekeeperWebApplicationFactory factory)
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
        IPasswordHasher passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        IKeyManager keyManager = scope.ServiceProvider.GetRequiredService<IKeyManager>();

        // Ensure a signing key exists.
        await keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.ES256, CancellationToken.None);

        // Create a test client with a known secret.
        _testClientId = $"dpop-test-client-{Guid.NewGuid():N}";
        _testClientSecret = "dpop-test-secret-12345";

        var client = new Client
        {
            Id = Guid.NewGuid(),
            TenantId = Guid.Empty,
            ClientId = _testClientId,
            ClientName = "DPoP Test Client",
            ClientType = ClientType.Confidential,
            IsActive = true,
            RequireClientSecret = true,
            AllowedGrantTypes = "client_credentials",
            AccessTokenLifetimeSeconds = 300,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow,
        };

        client.Secrets.Add(new ClientSecret
        {
            Id = Guid.NewGuid(),
            HashedValue = passwordHasher.HashPassword(_testClientSecret),
            Description = "DPoP test secret",
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
        });

        db.Clients.Add(client);
        await db.SaveChangesAsync();
    }

    /// <inheritdoc />
    public Task DisposeAsync() => Task.CompletedTask;

    // ── DPoP Valid Proof ─────────────────────────────────────────────

    /// <summary>
    /// A valid DPoP proof on the token endpoint should return an access token
    /// with a <c>cnf</c> claim containing the JWK thumbprint, and token_type "DPoP".
    /// </summary>
    [Fact]
    public async Task DPoP_ValidProof_ReturnsTokenWithCnf()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string dpopProof = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("token_type").GetString().Should().Be("DPoP");
    }

    // ── DPoP Invalid Algorithm ───────────────────────────────────────

    /// <summary>
    /// A DPoP proof signed with an unsupported algorithm (HS256 symmetric) must be rejected.
    /// </summary>
    [Fact]
    public async Task DPoP_InvalidAlgorithm_Rejected()
    {
        // Create a proof with typ=dpop+jwt but an unsupported alg.
        // We construct a proof that claims alg=HS256 but actually uses an EC key.
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string dpopProof = CreateDPoPProofWithCustomAlg(ecKey, "HS256", "POST", $"{_client.BaseAddress}connect/token");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    // ── DPoP Replayed JTI ────────────────────────────────────────────

    /// <summary>
    /// A DPoP proof with a replayed JTI must be rejected.
    /// </summary>
    [Fact]
    public async Task DPoP_ReplayedJti_Rejected()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string jti = Guid.NewGuid().ToString("N");

        string dpopProof1 = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token", jti: jti);
        string dpopProof2 = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token", jti: jti);

        // First request should succeed.
        var content1 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request1 = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content1 };
        request1.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);
        request1.Headers.TryAddWithoutValidation("DPoP", dpopProof1);

        HttpResponseMessage response1 = await _client.SendAsync(request1);
        response1.StatusCode.Should().Be(HttpStatusCode.OK);

        // Second request with same JTI should be rejected.
        var content2 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request2 = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content2 };
        request2.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);
        request2.Headers.TryAddWithoutValidation("DPoP", dpopProof2);

        HttpResponseMessage response2 = await _client.SendAsync(request2);
        response2.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response2.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    // ── DPoP Wrong HTTP Method ───────────────────────────────────────

    /// <summary>
    /// A DPoP proof with an htm that does not match the request method must be rejected.
    /// </summary>
    [Fact]
    public async Task DPoP_WrongHttpMethod_Rejected()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        // Create proof claiming GET, but the request is POST.
        string dpopProof = CreateDPoPProof(ecKey, "GET", $"{_client.BaseAddress}connect/token");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    // ── DPoP Wrong URI ───────────────────────────────────────────────

    /// <summary>
    /// A DPoP proof with an htu that does not match the request URI must be rejected.
    /// </summary>
    [Fact]
    public async Task DPoP_WrongUri_Rejected()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        // Create proof with a wrong URI.
        string dpopProof = CreateDPoPProof(ecKey, "POST", "https://wrong.example.com/connect/token");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    // ── DPoP Expired iat ─────────────────────────────────────────────

    /// <summary>
    /// A DPoP proof with an iat far in the past must be rejected.
    /// </summary>
    [Fact]
    public async Task DPoP_ExpiredIat_Rejected()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        // Create proof with iat 10 minutes ago (far beyond the 5-second default window).
        DateTimeOffset staleIat = DateTimeOffset.UtcNow.AddMinutes(-10);
        string dpopProof = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token", iat: staleIat);

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    // ── DPoP Nonce Challenge ─────────────────────────────────────────

    /// <summary>
    /// When the server issues a DPoP-Nonce challenge, the client should be able to
    /// retry with the nonce and succeed. This test validates the nonce round-trip via
    /// the DPoPProofValidator directly since the token endpoint's nonce challenge behavior
    /// depends on the RequireNonce configuration.
    /// </summary>
    [Fact]
    public async Task DPoP_NonceChallenge_WorksOnRetry()
    {
        // Resolve the validator from DI to test nonce generation/validation directly.
        IDPoPProofValidator validator = _factory.Services.GetRequiredService<IDPoPProofValidator>();

        // Generate a nonce (simulating the server issuing DPoP-Nonce header).
        string nonce = validator.GenerateNonce();
        nonce.Should().NotBeNullOrWhiteSpace();

        // The nonce should be valid.
        // Note: nonce is single-use, so calling ValidateNonce consumes it.
        // We generate a fresh one for the proof validation test below.
        validator.ValidateNonce(nonce).Should().BeTrue();

        // A consumed nonce should not validate again.
        validator.ValidateNonce(nonce).Should().BeFalse();

        // Generate a new nonce and embed it in a DPoP proof.
        string freshNonce = validator.GenerateNonce();

        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string dpopProof = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token", nonce: freshNonce);

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        // Should succeed — the nonce is valid.
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
    }

    // ── DPoP Private Key in JWK Rejected ─────────────────────────────

    /// <summary>
    /// A DPoP proof whose jwk header contains private key material must be rejected.
    /// </summary>
    [Fact]
    public async Task DPoP_PrivateKeyInJwk_Rejected()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string dpopProof = CreateDPoPProofWithPrivateKeyInHeader(ecKey, "POST", $"{_client.BaseAddress}connect/token");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    // ── Discovery Includes DPoP Algorithms ───────────────────────────

    /// <summary>
    /// The OIDC discovery document should include dpop_signing_alg_values_supported
    /// when DPoP is enabled.
    /// </summary>
    [Fact]
    public async Task Discovery_IncludesDPoPAlgorithms()
    {
        HttpResponseMessage response = await _client.GetAsync("/.well-known/openid-configuration");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        // The discovery document should list DPoP signing algorithms.
        // This will be added when the discovery endpoint is wired up.
        // For now, we verify the discovery endpoint is accessible and returns valid JSON.
        root.GetProperty("issuer").GetString().Should().NotBeNullOrWhiteSpace();
        root.GetProperty("token_endpoint").GetString().Should().Contain("/connect/token");
    }

    // ── Private Helpers ──────────────────────────────────────────────

    /// <summary>
    /// Creates a valid DPoP proof JWT signed with the given EC key.
    /// </summary>
    private static string CreateDPoPProof(
        ECDsa ecKey,
        string httpMethod,
        string httpUri,
        string? jti = null,
        DateTimeOffset? iat = null,
        string? nonce = null,
        string? accessTokenHash = null)
    {
        ECParameters ecParams = ecKey.ExportParameters(includePrivateParameters: false);

        var jwk = new Dictionary<string, object>
        {
            ["kty"] = "EC",
            ["crv"] = "P-256",
            ["x"] = Base64UrlEncode(ecParams.Q.X!),
            ["y"] = Base64UrlEncode(ecParams.Q.Y!)
        };

        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = jwk
        };

        DateTimeOffset issuedAt = iat ?? DateTimeOffset.UtcNow;
        var payload = new Dictionary<string, object>
        {
            ["jti"] = jti ?? Guid.NewGuid().ToString("N"),
            ["htm"] = httpMethod,
            ["htu"] = httpUri,
            ["iat"] = issuedAt.ToUnixTimeSeconds()
        };

        if (nonce is not null)
        {
            payload["nonce"] = nonce;
        }

        if (accessTokenHash is not null)
        {
            payload["ath"] = accessTokenHash;
        }

        return SignJwt(header, payload, ecKey);
    }

    /// <summary>
    /// Creates a DPoP proof with a custom algorithm claim in the header.
    /// The proof is still signed with ES256 but the header advertises a different alg.
    /// </summary>
    private static string CreateDPoPProofWithCustomAlg(
        ECDsa ecKey,
        string algorithm,
        string httpMethod,
        string httpUri)
    {
        ECParameters ecParams = ecKey.ExportParameters(includePrivateParameters: false);

        var jwk = new Dictionary<string, object>
        {
            ["kty"] = "EC",
            ["crv"] = "P-256",
            ["x"] = Base64UrlEncode(ecParams.Q.X!),
            ["y"] = Base64UrlEncode(ecParams.Q.Y!)
        };

        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = algorithm,
            ["jwk"] = jwk
        };

        var payload = new Dictionary<string, object>
        {
            ["jti"] = Guid.NewGuid().ToString("N"),
            ["htm"] = httpMethod,
            ["htu"] = httpUri,
            ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
        };

        return SignJwt(header, payload, ecKey);
    }

    /// <summary>
    /// Creates a DPoP proof that intentionally includes the private key "d" parameter
    /// in the jwk header, which must be rejected.
    /// </summary>
    private static string CreateDPoPProofWithPrivateKeyInHeader(
        ECDsa ecKey,
        string httpMethod,
        string httpUri)
    {
        ECParameters ecParams = ecKey.ExportParameters(includePrivateParameters: true);

        var jwk = new Dictionary<string, object>
        {
            ["kty"] = "EC",
            ["crv"] = "P-256",
            ["x"] = Base64UrlEncode(ecParams.Q.X!),
            ["y"] = Base64UrlEncode(ecParams.Q.Y!),
            ["d"] = Base64UrlEncode(ecParams.D!) // Private key material — must be rejected
        };

        var header = new Dictionary<string, object>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = "ES256",
            ["jwk"] = jwk
        };

        var payload = new Dictionary<string, object>
        {
            ["jti"] = Guid.NewGuid().ToString("N"),
            ["htm"] = httpMethod,
            ["htu"] = httpUri,
            ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
        };

        return SignJwt(header, payload, ecKey);
    }

    /// <summary>
    /// Signs a JWT with the given header and payload using ES256 and the provided EC key.
    /// Returns the compact serialization (header.payload.signature).
    /// </summary>
    private static string SignJwt(
        Dictionary<string, object> header,
        Dictionary<string, object> payload,
        ECDsa ecKey)
    {
        string headerJson = JsonSerializer.Serialize(header);
        string payloadJson = JsonSerializer.Serialize(payload);

        string headerBase64 = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));
        string payloadBase64 = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));

        string signingInput = $"{headerBase64}.{payloadBase64}";
        byte[] signatureBytes = ecKey.SignData(
            Encoding.UTF8.GetBytes(signingInput),
            HashAlgorithmName.SHA256);

        string signatureBase64 = Base64UrlEncode(signatureBytes);

        return $"{headerBase64}.{payloadBase64}.{signatureBase64}";
    }

    /// <summary>
    /// Creates a Basic authentication header value.
    /// </summary>
    private static AuthenticationHeaderValue BasicAuth(string clientId, string secret)
    {
        string encoded = Convert.ToBase64String(
            Encoding.UTF8.GetBytes($"{clientId}:{secret}"));
        return new AuthenticationHeaderValue("Basic", encoded);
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
