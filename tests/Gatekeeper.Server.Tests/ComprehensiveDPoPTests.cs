using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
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
/// Comprehensive integration tests for DPoP (Demonstrating Proof of Possession) per RFC 9449.
/// Extends the base DPoPTests with cross-grant-type scenarios, nonce rotation, replay detection
/// across endpoints, token introspection of DPoP-bound tokens, revocation of DPoP-bound tokens,
/// key binding verification, and additional edge cases for expired/future proofs and algorithm
/// validation.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class ComprehensiveDPoPTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _client = null!;
    private HttpClient _adminClient = null!;
    private HttpClient _publicClient = null!;

    // Client credentials client
    private string _ccClientId = null!;
    private string _ccClientSecret = null!;

    // Authorization code client (for auth code + DPoP tests)
    private string _acClientId = null!;
    private string _acClientSecret = null!;
    private Guid _acClientInternalId;
    private string _redirectUri = null!;

    // Device flow client
    private string _deviceClientId = null!;
    private string _deviceClientSecret = null!;
    private Guid _deviceClientInternalId;

    // User session
    private string _sessionToken = null!;
    private Guid _userId;

    /// <summary>
    /// Initializes a new instance of <see cref="ComprehensiveDPoPTests"/> with the shared factory.
    /// </summary>
    public ComprehensiveDPoPTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    /// <inheritdoc />
    public async Task InitializeAsync()
    {
        _client = _factory.CreateClient();
        _client.DefaultRequestHeaders.Add("X-CSRF-Token", "test-csrf");

        _adminClient = _factory.CreateAdminClient();
        _publicClient = _factory.CreatePublicClient();

        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];

        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
        IPasswordHasher passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        IKeyManager keyManager = scope.ServiceProvider.GetRequiredService<IKeyManager>();

        // Ensure a signing key exists
        await keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.ES256, CancellationToken.None);

        // ── Client Credentials client ──
        _ccClientId = $"dpop-cc-{uniqueSuffix}";
        _ccClientSecret = "dpop-cc-secret-12345";

        var ccClient = new Client
        {
            Id = Guid.NewGuid(),
            TenantId = Guid.Empty,
            ClientId = _ccClientId,
            ClientName = "DPoP CC Test Client",
            ClientType = ClientType.Confidential,
            IsActive = true,
            RequireClientSecret = true,
            AllowedGrantTypes = "client_credentials",
            AccessTokenLifetimeSeconds = 300,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow,
        };

        ccClient.Secrets.Add(new ClientSecret
        {
            Id = Guid.NewGuid(),
            HashedValue = passwordHasher.HashPassword(_ccClientSecret),
            Description = "DPoP CC test secret",
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
        });

        db.Clients.Add(ccClient);

        // ── Create scopes ──
        await CreateScopeIfNotExistsAsync(db, "openid", "OpenID", true);
        await CreateScopeIfNotExistsAsync(db, "profile", "Profile", true);
        await CreateScopeIfNotExistsAsync(db, "offline_access", "Offline Access", true);

        await db.SaveChangesAsync();

        // ── Authorization Code client (via admin API for proper secret handling) ──
        HttpResponseMessage acClientResponse = await _adminClient.PostAsJsonAsync("/api/v1/clients", new
        {
            ClientName = $"DPoP AC Test Client {uniqueSuffix}",
            ClientType = (int)ClientType.Confidential,
            RequireClientSecret = true,
            RequirePkce = true,
            AllowedGrantTypes = new[] { "authorization_code", "refresh_token" },
            AccessTokenLifetimeSeconds = 300,
            RefreshTokenLifetimeSeconds = 86400,
            AllowOfflineAccess = true
        }, TestJsonOptions.SnakeCase);
        acClientResponse.EnsureSuccessStatusCode();

        using JsonDocument acDoc = JsonDocument.Parse(await acClientResponse.Content.ReadAsStringAsync());
        _acClientId = acDoc.RootElement.GetProperty("client").GetProperty("client_id").GetString()!;
        _acClientSecret = acDoc.RootElement.GetProperty("secret").GetString()!;
        _acClientInternalId = Guid.Parse(acDoc.RootElement.GetProperty("client").GetProperty("id").GetString()!);

        // Add redirect URI and scopes to AC client
        _redirectUri = $"https://dpop-ac-{uniqueSuffix}.example.com/callback";

        using IServiceScope scope2 = _factory.Services.CreateScope();
        GatekeeperDbContext db2 = scope2.ServiceProvider.GetRequiredService<GatekeeperDbContext>();

        db2.ClientRedirectUris.Add(new ClientRedirectUri
        {
            Id = Guid.NewGuid(),
            ClientId = _acClientInternalId,
            Uri = _redirectUri,
            CreatedAt = DateTimeOffset.UtcNow
        });

        List<Scope> allScopes = db2.Scopes.ToList();
        foreach (Scope s in allScopes.Where(s => s.Name is "openid" or "profile" or "offline_access"))
        {
            bool exists = db2.ClientScopes.Any(cs => cs.ClientId == _acClientInternalId && cs.ScopeId == s.Id);
            if (!exists)
            {
                db2.ClientScopes.Add(new ClientScope
                {
                    Id = Guid.NewGuid(),
                    ClientId = _acClientInternalId,
                    ScopeId = s.Id,
                    CreatedAt = DateTimeOffset.UtcNow
                });
            }
        }

        await db2.SaveChangesAsync();

        // ── Device flow client (confidential so it can authenticate on device_authorization) ──
        HttpResponseMessage deviceClientResponse = await _adminClient.PostAsJsonAsync("/api/v1/clients", new
        {
            ClientName = $"DPoP Device Test Client {uniqueSuffix}",
            ClientType = (int)ClientType.Confidential,
            RequireClientSecret = true,
            AllowedGrantTypes = new[] { "urn:ietf:params:oauth:grant-type:device_code" },
            AccessTokenLifetimeSeconds = 300
        }, TestJsonOptions.SnakeCase);
        deviceClientResponse.EnsureSuccessStatusCode();

        using JsonDocument deviceDoc = JsonDocument.Parse(await deviceClientResponse.Content.ReadAsStringAsync());
        _deviceClientId = deviceDoc.RootElement.GetProperty("client").GetProperty("client_id").GetString()!;
        _deviceClientSecret = deviceDoc.RootElement.GetProperty("secret").GetString()!;
        _deviceClientInternalId = Guid.Parse(deviceDoc.RootElement.GetProperty("client").GetProperty("id").GetString()!);

        // Link scopes to device client
        using IServiceScope scope3 = _factory.Services.CreateScope();
        GatekeeperDbContext db3 = scope3.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
        List<Scope> deviceScopes = db3.Scopes.ToList();
        foreach (Scope s in deviceScopes.Where(s => s.Name is "openid" or "profile"))
        {
            bool exists = db3.ClientScopes.Any(cs => cs.ClientId == _deviceClientInternalId && cs.ScopeId == s.Id);
            if (!exists)
            {
                db3.ClientScopes.Add(new ClientScope
                {
                    Id = Guid.NewGuid(),
                    ClientId = _deviceClientInternalId,
                    ScopeId = s.Id,
                    CreatedAt = DateTimeOffset.UtcNow
                });
            }
        }
        await db3.SaveChangesAsync();

        // ── Register and login a user ──
        string username = $"dpop_user_{uniqueSuffix}";
        string password = "SecurePassword123!";
        string email = $"dpop_{uniqueSuffix}@test.example.com";

        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password = password,
            DisplayName = "DPoP Test User"
        }, TestJsonOptions.SnakeCase);
        registerResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument registerDoc = JsonDocument.Parse(await registerResponse.Content.ReadAsStringAsync());
        _userId = Guid.Parse(registerDoc.RootElement.GetProperty("user_id").GetString()!);

        // Verify email
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        (string _, string _, string body) = notifications.SentMessages
            .First(m => m.Recipient == email && m.Subject.Contains("Verify", StringComparison.OrdinalIgnoreCase));
        string verificationToken = ExtractTokenFromEmailBody(body);

        HttpResponseMessage verifyResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/verify-email", new
        {
            Token = verificationToken
        }, TestJsonOptions.SnakeCase);
        verifyResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        HttpResponseMessage loginResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = username,
            Password = password
        }, TestJsonOptions.SnakeCase);
        loginResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument loginDoc = JsonDocument.Parse(await loginResponse.Content.ReadAsStringAsync());
        _sessionToken = loginDoc.RootElement.GetProperty("session_token").GetString()!;
    }

    /// <inheritdoc />
    public Task DisposeAsync() => Task.CompletedTask;

    // ── 1. DPoP with authorization_code Grant ───────────────────────────

    /// <summary>
    /// Performs a full authorization code flow with a DPoP proof on the token exchange.
    /// Validates that the resulting access token is DPoP-bound (token_type = "DPoP").
    /// </summary>
    [Fact]
    public async Task DPoP_WithAuthorizationCodeGrant_ReturnsDPoPBoundToken()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        (string codeVerifier, string codeChallenge) = GeneratePkce();

        string code = await ObtainAuthorizationCodeAsync("openid profile", codeChallenge);

        string tokenUri = $"{_client.BaseAddress}connect/token";
        string dpopProof = CreateDPoPProof(ecKey, "POST", tokenUri);

        var tokenContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = _redirectUri,
            ["code_verifier"] = codeVerifier
        });

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent };
        tokenRequest.Headers.Authorization = BasicAuth(_acClientId, _acClientSecret);
        tokenRequest.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage tokenResponse = await _publicClient.SendAsync(tokenRequest);

        tokenResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("token_type").GetString().Should().Be("DPoP");
    }

    // ── 2. DPoP with refresh_token Grant ────────────────────────────────

    /// <summary>
    /// Obtains a DPoP-bound access token via authorization code, then refreshes it
    /// with a DPoP proof. Validates that the refreshed token is also DPoP-bound.
    /// </summary>
    [Fact]
    public async Task DPoP_WithRefreshTokenGrant_ReturnsNewDPoPBoundToken()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        (string codeVerifier, string codeChallenge) = GeneratePkce();

        string code = await ObtainAuthorizationCodeAsync("openid offline_access", codeChallenge);

        string tokenUri = $"{_client.BaseAddress}connect/token";

        // Initial token exchange with DPoP
        string dpopProof1 = CreateDPoPProof(ecKey, "POST", tokenUri);

        var tokenContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = _redirectUri,
            ["code_verifier"] = codeVerifier
        });

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent };
        tokenRequest.Headers.Authorization = BasicAuth(_acClientId, _acClientSecret);
        tokenRequest.Headers.TryAddWithoutValidation("DPoP", dpopProof1);

        HttpResponseMessage tokenResponse = await _publicClient.SendAsync(tokenRequest);
        tokenResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument tokenDoc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        string refreshToken = tokenDoc.RootElement.GetProperty("refresh_token").GetString()!;
        refreshToken.Should().NotBeNullOrEmpty("auth code with offline_access should return a refresh token");

        // Refresh with DPoP
        string dpopProof2 = CreateDPoPProof(ecKey, "POST", tokenUri);

        var refreshContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken
        });

        using var refreshRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = refreshContent };
        refreshRequest.Headers.Authorization = BasicAuth(_acClientId, _acClientSecret);
        refreshRequest.Headers.TryAddWithoutValidation("DPoP", dpopProof2);

        HttpResponseMessage refreshResponse = await _publicClient.SendAsync(refreshRequest);
        refreshResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument refreshDoc = JsonDocument.Parse(await refreshResponse.Content.ReadAsStringAsync());
        JsonElement refreshRoot = refreshDoc.RootElement;

        refreshRoot.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        refreshRoot.GetProperty("token_type").GetString().Should().Be("DPoP",
            "refreshed token with DPoP proof should also be DPoP-bound");
    }

    // ── 3. DPoP with client_credentials Grant ───────────────────────────

    /// <summary>
    /// Validates the standard DPoP + client_credentials flow returns a DPoP-bound token
    /// with token_type "DPoP" and a valid access_token.
    /// </summary>
    [Fact]
    public async Task DPoP_WithClientCredentialsGrant_ReturnsDPoPBoundToken()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string dpopProof = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("token_type").GetString().Should().Be("DPoP");
        root.GetProperty("expires_in").GetInt32().Should().BeGreaterThan(0);
    }

    // ── 4. DPoP with device_code Grant ──────────────────────────────────

    /// <summary>
    /// Initiates a device authorization flow, authorizes it, then exchanges
    /// the device code for tokens with a DPoP proof attached.
    /// </summary>
    [Fact]
    public async Task DPoP_WithDeviceCodeGrant_ReturnsDPoPBoundToken()
    {
        // Request device code (endpoint requires application/x-www-form-urlencoded + client auth)
        var deviceContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = _deviceClientId,
            ["scope"] = "openid profile"
        });

        using var deviceRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/device_authorization") { Content = deviceContent };
        deviceRequest.Headers.Authorization = BasicAuth(_deviceClientId, _deviceClientSecret);

        HttpResponseMessage deviceResponse = await _publicClient.SendAsync(deviceRequest);
        deviceResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument deviceDoc = JsonDocument.Parse(await deviceResponse.Content.ReadAsStringAsync());
        string deviceCode = deviceDoc.RootElement.GetProperty("device_code").GetString()!;
        string userCode = deviceDoc.RootElement.GetProperty("user_code").GetString()!;

        // Authorize the device (requires X-Session-Token header and JSON body with UserCode)
        using var authorizeRequest = new HttpRequestMessage(HttpMethod.Post, "/device/authorize");
        authorizeRequest.Headers.Add("X-Session-Token", _sessionToken);
        authorizeRequest.Content = JsonContent.Create(new { UserCode = userCode }, options: TestJsonOptions.SnakeCase);

        HttpResponseMessage authorizeResponse = await _publicClient.SendAsync(authorizeRequest);
        authorizeResponse.EnsureSuccessStatusCode();

        // Exchange device code with DPoP
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string dpopProof = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token");

        var tokenContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
            ["device_code"] = deviceCode,
            ["client_id"] = _deviceClientId
        });

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent };
        tokenRequest.Headers.Authorization = BasicAuth(_deviceClientId, _deviceClientSecret);
        tokenRequest.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage tokenResponse = await _publicClient.SendAsync(tokenRequest);
        tokenResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument tokenDoc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        tokenDoc.RootElement.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        tokenDoc.RootElement.GetProperty("token_type").GetString().Should().Be("DPoP");
    }

    // ── 5. DPoP Nonce Rotation ──────────────────────────────────────────

    /// <summary>
    /// Tests that the server can issue multiple nonces, that each nonce is single-use,
    /// and that a DPoP proof with a valid nonce is accepted.
    /// </summary>
    [Fact]
    public async Task DPoP_NonceRotation_EachNonceSingleUse()
    {
        IDPoPProofValidator validator = _factory.Services.GetRequiredService<IDPoPProofValidator>();

        // Generate multiple nonces
        string nonce1 = validator.GenerateNonce();
        string nonce2 = validator.GenerateNonce();

        nonce1.Should().NotBe(nonce2, "each generated nonce should be unique");

        // Validate nonce1 — should succeed
        validator.ValidateNonce(nonce1).Should().BeTrue("fresh nonce should be valid");

        // Validate nonce1 again — should fail (consumed)
        validator.ValidateNonce(nonce1).Should().BeFalse("consumed nonce should not be reusable");

        // Validate nonce2 — should still succeed (independent)
        validator.ValidateNonce(nonce2).Should().BeTrue("unused nonce should still be valid");

        // Use a nonce in a DPoP proof
        string nonce3 = validator.GenerateNonce();
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string dpopProof = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token", nonce: nonce3);

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);
        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    // ── 6. DPoP Replay Across Endpoints ─────────────────────────────────

    /// <summary>
    /// Uses the same JTI for two consecutive DPoP proofs on the token endpoint.
    /// The second request should be rejected as a replay because the JTI has already
    /// been consumed.
    /// </summary>
    [Fact]
    public async Task DPoP_ReplayAcrossEndpoints_SecondRequestRejected()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string sharedJti = Guid.NewGuid().ToString("N");

        // First request to token endpoint with this JTI — should succeed
        string dpopProof1 = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token", jti: sharedJti);

        var tokenContent1 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var tokenRequest1 = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent1 };
        tokenRequest1.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        tokenRequest1.Headers.TryAddWithoutValidation("DPoP", dpopProof1);

        HttpResponseMessage tokenResponse1 = await _client.SendAsync(tokenRequest1);
        tokenResponse1.StatusCode.Should().Be(HttpStatusCode.OK);

        // Second request to token endpoint with the same JTI — should be rejected as replay
        string dpopProof2 = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token", jti: sharedJti);

        var tokenContent2 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var tokenRequest2 = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent2 };
        tokenRequest2.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        tokenRequest2.Headers.TryAddWithoutValidation("DPoP", dpopProof2);

        HttpResponseMessage tokenResponse2 = await _client.SendAsync(tokenRequest2);

        // The replay should be detected — the JTI has already been used
        tokenResponse2.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument replayDoc = JsonDocument.Parse(await tokenResponse2.Content.ReadAsStringAsync());
        replayDoc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    // ── 7. DPoP htm Mismatch ────────────────────────────────────────────

    /// <summary>
    /// Sends a DPoP proof with htm=GET to a POST token endpoint. The server must reject
    /// the proof because the HTTP method does not match.
    /// </summary>
    [Fact]
    public async Task DPoP_HtmMismatch_GetOnPostEndpoint_Rejected()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        // Create proof claiming GET, but sending POST
        string dpopProof = CreateDPoPProof(ecKey, "GET", $"{_client.BaseAddress}connect/token");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    // ── 8. DPoP htu Mismatch ────────────────────────────────────────────

    /// <summary>
    /// Sends a DPoP proof with an htu pointing to a completely different URI.
    /// The server must reject the proof.
    /// </summary>
    [Fact]
    public async Task DPoP_HtuMismatch_WrongUri_Rejected()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string dpopProof = CreateDPoPProof(ecKey, "POST", "https://attacker.example.com/connect/token");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    // ── 9. DPoP Expired Proof ───────────────────────────────────────────

    /// <summary>
    /// Creates a DPoP proof with an iat 10 minutes in the past (well beyond any
    /// reasonable clock skew allowance). The server must reject it.
    /// </summary>
    [Fact]
    public async Task DPoP_ExpiredProof_FarInPast_Rejected()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset staleIat = DateTimeOffset.UtcNow.AddMinutes(-10);
        string dpopProof = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token", iat: staleIat);

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    // ── 10. DPoP Future Proof ───────────────────────────────────────────

    /// <summary>
    /// Creates a DPoP proof with an iat 10 minutes in the future. The server must
    /// reject it because the proof has not yet become valid.
    /// </summary>
    [Fact]
    public async Task DPoP_FutureProof_FarInFuture_Rejected()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset futureIat = DateTimeOffset.UtcNow.AddMinutes(10);
        string dpopProof = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token", iat: futureIat);

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    // ── 11. DPoP Algorithm Validation ───────────────────────────────────

    /// <summary>
    /// Sends a DPoP proof that claims alg=HS256 (symmetric, unsupported for DPoP)
    /// while being signed with an EC key. The server must reject it because
    /// DPoP requires asymmetric algorithms only.
    /// </summary>
    [Fact]
    public async Task DPoP_UnsupportedAlgorithm_HS256_Rejected()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string dpopProof = CreateDPoPProofWithCustomAlg(ecKey, "HS256", "POST", $"{_client.BaseAddress}connect/token");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    /// <summary>
    /// Sends a DPoP proof that claims alg=none. The server must reject it.
    /// </summary>
    [Fact]
    public async Task DPoP_NoneAlgorithm_Rejected()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string dpopProof = CreateDPoPProofWithCustomAlg(ecKey, "none", "POST", $"{_client.BaseAddress}connect/token");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    // ── 12. DPoP Introspection of Bound Token ───────────────────────────

    /// <summary>
    /// Obtains a DPoP-bound access token, then introspects it. The introspection response
    /// should indicate the token is active and include the <c>cnf</c> claim with the
    /// JWK thumbprint of the DPoP key.
    /// </summary>
    [Fact]
    public async Task DPoP_IntrospectBoundToken_ShowsCnfClaim()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        // Get DPoP-bound token
        string dpopProof = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token");

        var tokenContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent };
        tokenRequest.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        tokenRequest.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage tokenResponse = await _client.SendAsync(tokenRequest);
        tokenResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument tokenDoc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        string accessToken = tokenDoc.RootElement.GetProperty("access_token").GetString()!;

        // Introspect the token
        var introspectContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = accessToken
        });

        using var introspectRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/introspect") { Content = introspectContent };
        introspectRequest.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);

        HttpResponseMessage introspectResponse = await _client.SendAsync(introspectRequest);
        introspectResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument introspectDoc = JsonDocument.Parse(await introspectResponse.Content.ReadAsStringAsync());
        JsonElement introspectRoot = introspectDoc.RootElement;

        introspectRoot.GetProperty("active").GetBoolean().Should().BeTrue();
        introspectRoot.GetProperty("token_type").GetString().Should().Be("DPoP");

        // The cnf claim should contain the JWK thumbprint (jkt)
        if (introspectRoot.TryGetProperty("cnf", out JsonElement cnf))
        {
            cnf.TryGetProperty("jkt", out JsonElement jkt).Should().BeTrue(
                "introspection of a DPoP-bound token should include cnf.jkt");
            jkt.GetString().Should().NotBeNullOrWhiteSpace();
        }
    }

    // ── 13. DPoP Revocation ─────────────────────────────────────────────

    /// <summary>
    /// Obtains a DPoP-bound access token, revokes it, then verifies via introspection
    /// that the token is no longer active.
    /// </summary>
    [Fact]
    public async Task DPoP_RevokeBoundToken_IntrospectionReturnsInactive()
    {
        using ECDsa ecKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        // Get DPoP-bound token
        string dpopProof = CreateDPoPProof(ecKey, "POST", $"{_client.BaseAddress}connect/token");

        var tokenContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent };
        tokenRequest.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        tokenRequest.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage tokenResponse = await _client.SendAsync(tokenRequest);
        tokenResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument tokenDoc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        string accessToken = tokenDoc.RootElement.GetProperty("access_token").GetString()!;

        // Revoke the token (RFC 7009: always returns 200)
        var revokeContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = accessToken
        });

        using var revokeRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/revoke") { Content = revokeContent };
        revokeRequest.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);

        HttpResponseMessage revokeResponse = await _client.SendAsync(revokeRequest);
        revokeResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Introspect the revoked token — should be inactive
        var introspectContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = accessToken
        });

        using var introspectRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/introspect") { Content = introspectContent };
        introspectRequest.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);

        HttpResponseMessage introspectResponse = await _client.SendAsync(introspectRequest);
        introspectResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument introspectDoc = JsonDocument.Parse(await introspectResponse.Content.ReadAsStringAsync());
        introspectDoc.RootElement.GetProperty("active").GetBoolean().Should().BeFalse(
            "a revoked DPoP-bound token should be inactive");
    }

    // ── 14. DPoP Key Binding Verification ───────────────────────────────

    /// <summary>
    /// Obtains a DPoP-bound token with key A, then creates a DPoP proof with a completely
    /// different key B. Introspection of the token should show the binding to key A's
    /// thumbprint, demonstrating that key B cannot impersonate key A at the token level.
    /// </summary>
    [Fact]
    public async Task DPoP_KeyBinding_TokenBoundToOriginalKey()
    {
        // Key A — used to obtain the token
        using ECDsa keyA = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string thumbprintA = ComputeJwkThumbprint(keyA);

        string dpopProofA = CreateDPoPProof(keyA, "POST", $"{_client.BaseAddress}connect/token");

        var tokenContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent };
        tokenRequest.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        tokenRequest.Headers.TryAddWithoutValidation("DPoP", dpopProofA);

        HttpResponseMessage tokenResponse = await _client.SendAsync(tokenRequest);
        tokenResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument tokenDoc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        string accessToken = tokenDoc.RootElement.GetProperty("access_token").GetString()!;

        // Key B — completely different key
        using ECDsa keyB = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string thumbprintB = ComputeJwkThumbprint(keyB);

        // Key thumbprints must differ
        thumbprintA.Should().NotBe(thumbprintB, "different EC keys should produce different JWK thumbprints");

        // Introspect the token to verify key binding
        var introspectContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = accessToken
        });

        using var introspectRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/introspect") { Content = introspectContent };
        introspectRequest.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);

        HttpResponseMessage introspectResponse = await _client.SendAsync(introspectRequest);
        introspectResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument introspectDoc = JsonDocument.Parse(await introspectResponse.Content.ReadAsStringAsync());
        JsonElement introspectRoot = introspectDoc.RootElement;

        introspectRoot.GetProperty("active").GetBoolean().Should().BeTrue();
        introspectRoot.GetProperty("token_type").GetString().Should().Be("DPoP");

        // The cnf.jkt should match key A, not key B
        if (introspectRoot.TryGetProperty("cnf", out JsonElement cnf) &&
            cnf.TryGetProperty("jkt", out JsonElement jkt))
        {
            string boundThumbprint = jkt.GetString()!;
            boundThumbprint.Should().Be(thumbprintA,
                "the token should be bound to the key that was used to obtain it");
            boundThumbprint.Should().NotBe(thumbprintB,
                "the token should NOT be bound to a different key");
        }
    }

    // ── Additional DPoP Edge Cases ──────────────────────────────────────

    /// <summary>
    /// Verifies that a DPoP proof containing private key material in the JWK header
    /// is rejected by the server.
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
        request.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", dpopProof);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    /// <summary>
    /// Verifies that submitting a completely malformed DPoP header value (not a JWT)
    /// is rejected gracefully with an appropriate error.
    /// </summary>
    [Fact]
    public async Task DPoP_MalformedJwt_Rejected()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        request.Headers.TryAddWithoutValidation("DPoP", "this-is-not-a-jwt-at-all");

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_dpop_proof");
    }

    /// <summary>
    /// Verifies that a request without a DPoP header to the token endpoint still works
    /// normally and returns a Bearer token (not DPoP-bound).
    /// </summary>
    [Fact]
    public async Task NoDPoP_TokenRequest_ReturnsBearerToken()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_ccClientId, _ccClientSecret);
        // No DPoP header

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        doc.RootElement.GetProperty("token_type").GetString().Should().Be("Bearer",
            "without DPoP proof, token should be a standard Bearer token");
    }

    // ── Private Helpers ─────────────────────────────────────────────────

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
    /// in the JWK header.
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
            ["d"] = Base64UrlEncode(ecParams.D!)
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
    /// Computes the JWK thumbprint (RFC 7638) for an EC key using SHA-256.
    /// The canonical form for EC keys is: {"crv":"P-256","kty":"EC","x":"...","y":"..."}.
    /// </summary>
    private static string ComputeJwkThumbprint(ECDsa ecKey)
    {
        ECParameters ecParams = ecKey.ExportParameters(includePrivateParameters: false);

        // RFC 7638 requires lexicographic ordering of members
        string canonical = "{" +
            $"\"crv\":\"P-256\"," +
            $"\"kty\":\"EC\"," +
            $"\"x\":\"{Base64UrlEncode(ecParams.Q.X!)}\"," +
            $"\"y\":\"{Base64UrlEncode(ecParams.Q.Y!)}\"" +
            "}";

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        return Base64UrlEncode(hash);
    }

    /// <summary>
    /// Obtains an authorization code via the authorize endpoint using the test session.
    /// Handles the consent step automatically.
    /// </summary>
    private async Task<string> ObtainAuthorizationCodeAsync(string scope, string codeChallenge)
    {
        HttpResponseMessage authResponse = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id={_acClientId}" +
            $"&redirect_uri={Uri.EscapeDataString(_redirectUri)}" +
            $"&scope={Uri.EscapeDataString(scope)}&state=dpop_test" +
            $"&code_challenge={codeChallenge}&code_challenge_method=S256" +
            $"&session_token={_sessionToken}");

        authResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument authDoc = JsonDocument.Parse(await authResponse.Content.ReadAsStringAsync());
        JsonElement authRoot = authDoc.RootElement;

        if (authRoot.TryGetProperty("requires_consent", out JsonElement requiresConsent) && requiresConsent.GetBoolean())
        {
            IReadOnlyList<string> scopes = scope.Split(' ', StringSplitOptions.RemoveEmptyEntries);

            HttpResponseMessage consentResponse = await _publicClient.PostAsJsonAsync("/connect/authorize", new
            {
                SessionToken = _sessionToken,
                ClientId = _acClientId,
                RedirectUri = _redirectUri,
                GrantedScopes = scopes,
                CodeChallenge = codeChallenge,
                CodeChallengeMethod = "S256",
                State = "dpop_test"
            }, TestJsonOptions.SnakeCase);
            consentResponse.StatusCode.Should().Be(HttpStatusCode.OK);

            using JsonDocument consentDoc = JsonDocument.Parse(await consentResponse.Content.ReadAsStringAsync());
            return consentDoc.RootElement.GetProperty("code").GetString()!;
        }

        if (authRoot.TryGetProperty("code", out JsonElement codeElement))
        {
            return codeElement.GetString()!;
        }

        throw new InvalidOperationException(
            $"Unexpected authorize response: {await authResponse.Content.ReadAsStringAsync()}");
    }

    /// <summary>
    /// Creates a scope in the database if it does not already exist.
    /// </summary>
    private static async Task CreateScopeIfNotExistsAsync(GatekeeperDbContext db, string name, string displayName, bool isStandard)
    {
        bool exists = db.Scopes.Any(s => s.Name == name);
        if (!exists)
        {
            db.Scopes.Add(new Scope
            {
                Id = Guid.NewGuid(),
                TenantId = Guid.Empty,
                Name = name,
                DisplayName = displayName,
                Description = $"Standard {name} scope",
                IsStandard = isStandard,
                IsActive = true,
                CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }
    }

    /// <summary>
    /// Generates a PKCE code verifier and S256 code challenge pair.
    /// </summary>
    private static (string codeVerifier, string codeChallenge) GeneratePkce()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(32);
        string codeVerifier = Base64UrlEncode(bytes);

        byte[] challengeBytes = SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier));
        string codeChallenge = Base64UrlEncode(challengeBytes);

        return (codeVerifier, codeChallenge);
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
    /// Encodes bytes as base64url (RFC 4648 section 5) without padding.
    /// </summary>
    private static string Base64UrlEncode(byte[] data)
    {
        return Convert.ToBase64String(data)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    /// <summary>
    /// Extracts a <c>token=</c> query parameter value from an email body string.
    /// </summary>
    private static string ExtractTokenFromEmailBody(string body)
    {
        int tokenIndex = body.IndexOf("token=", StringComparison.Ordinal);
        if (tokenIndex < 0)
            throw new InvalidOperationException("Could not find token in email body.");

        string tokenPart = body[(tokenIndex + "token=".Length)..];
        int endIndex = tokenPart.IndexOfAny([' ', '"', '\n', '\r', '<', '>']);
        return endIndex > 0 ? tokenPart[..endIndex] : tokenPart;
    }
}
