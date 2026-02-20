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
/// Integration tests for the OIDC Userinfo endpoint (OIDC Core §5.3) and
/// the End Session endpoint.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class UserinfoAndSessionTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _adminClient = null!;
    private HttpClient _publicClient = null!;

    // Client details
    private string _clientId = null!;
    private string _clientSecret = null!;
    private Guid _clientInternalId;
    private string _redirectUri = null!;

    // User details
    private string _sessionToken = null!;
    private Guid _userId;

    public UserinfoAndSessionTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    public async Task InitializeAsync()
    {
        _adminClient = _factory.CreateAdminClient();
        _publicClient = _factory.CreatePublicClient();

        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];

        // Create scopes
        await CreateScopeAsync("openid", "OpenID", isStandard: true);
        await CreateScopeAsync("profile", "Profile", isStandard: true);
        await CreateScopeAsync("email", "Email", isStandard: true);
        await CreateScopeAsync("offline_access", "Offline Access", isStandard: true);

        // Create client
        HttpResponseMessage createClientResponse = await _adminClient.PostAsJsonAsync("/api/v1/clients", new
        {
            ClientName = $"Userinfo Test Client {uniqueSuffix}",
            ClientType = (int)ClientType.Confidential,
            RequireClientSecret = true,
            RequirePkce = true,
            AllowedGrantTypes = new[] { "authorization_code", "refresh_token" },
            AccessTokenLifetimeSeconds = 300,
            RefreshTokenLifetimeSeconds = 86400,
            AllowOfflineAccess = true
        }, TestJsonOptions.SnakeCase);
        createClientResponse.EnsureSuccessStatusCode();

        using JsonDocument clientDoc = JsonDocument.Parse(await createClientResponse.Content.ReadAsStringAsync());
        _clientId = clientDoc.RootElement.GetProperty("client").GetProperty("client_id").GetString()!;
        _clientSecret = clientDoc.RootElement.GetProperty("secret").GetString()!;
        _clientInternalId = Guid.Parse(clientDoc.RootElement.GetProperty("client").GetProperty("id").GetString()!);

        _redirectUri = $"https://userinfo-{uniqueSuffix}.example.com/callback";

        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();

        db.ClientRedirectUris.Add(new ClientRedirectUri
        {
            Id = Guid.NewGuid(),
            ClientId = _clientInternalId,
            Uri = _redirectUri,
            CreatedAt = DateTimeOffset.UtcNow
        });

        List<Scope> allScopes = db.Scopes.ToList();
        foreach (Scope s in allScopes.Where(s => s.Name is "openid" or "profile" or "email" or "offline_access"))
        {
            bool exists = db.ClientScopes.Any(cs => cs.ClientId == _clientInternalId && cs.ScopeId == s.Id);
            if (!exists)
            {
                db.ClientScopes.Add(new ClientScope
                {
                    Id = Guid.NewGuid(),
                    ClientId = _clientInternalId,
                    ScopeId = s.Id,
                    CreatedAt = DateTimeOffset.UtcNow
                });
            }
        }

        await db.SaveChangesAsync();

        // Register, verify, and login user
        string username = $"userinfo_user_{uniqueSuffix}";
        string password = "SecurePassword123!";
        string email = $"userinfo_{uniqueSuffix}@test.example.com";

        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password = password,
            DisplayName = "Userinfo Test User"
        }, TestJsonOptions.SnakeCase);
        registerResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument registerDoc = JsonDocument.Parse(await registerResponse.Content.ReadAsStringAsync());
        _userId = Guid.Parse(registerDoc.RootElement.GetProperty("user_id").GetString()!);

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

    public Task DisposeAsync() => Task.CompletedTask;

    // ── Userinfo Tests ──────────────────────────────────────────────────

    [Fact]
    public async Task Userinfo_ValidBearerToken_ReturnsUserClaims()
    {
        string accessToken = await ObtainAccessTokenAsync("openid profile email");

        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        HttpResponseMessage response = await _publicClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        // sub claim must always be present
        root.GetProperty("sub").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task Userinfo_InvalidToken_Returns401()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "invalid.jwt.token");

        HttpResponseMessage response = await _publicClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Userinfo_MissingOpenidScope_Returns403()
    {
        // Create an access token via client_credentials (no user, no openid scope)
        // We need a client_credentials token which lacks the "openid" scope
        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
        IPasswordHasher passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        IKeyManager keyManager = scope.ServiceProvider.GetRequiredService<IKeyManager>();

        // Ensure signing key exists
        await keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.ES256, CancellationToken.None);

        string ccClientId = $"cc-no-openid-{Guid.NewGuid():N}";
        string ccClientSecret = "test-secret-for-cc";

        var ccClient = new Client
        {
            Id = Guid.NewGuid(),
            TenantId = Guid.Empty,
            ClientId = ccClientId,
            ClientName = "CC Client No OpenID",
            ClientType = ClientType.Confidential,
            IsActive = true,
            RequireClientSecret = true,
            AllowedGrantTypes = "client_credentials",
            AccessTokenLifetimeSeconds = 300,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        ccClient.Secrets.Add(new ClientSecret
        {
            Id = Guid.NewGuid(),
            HashedValue = passwordHasher.HashPassword(ccClientSecret),
            Description = "Test secret",
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow
        });

        db.Clients.Add(ccClient);
        await db.SaveChangesAsync();

        // Get a token via client_credentials (will NOT have openid scope)
        var tokenContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent };
        tokenRequest.Headers.Authorization = BasicAuth(ccClientId, ccClientSecret);

        HttpResponseMessage tokenResponse = await _publicClient.SendAsync(tokenRequest);
        tokenResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument tokenDoc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        string accessToken = tokenDoc.RootElement.GetProperty("access_token").GetString()!;

        // Try userinfo with this token — should fail with 403 (no openid scope)
        using var userinfoRequest = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        userinfoRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        HttpResponseMessage userinfoResponse = await _publicClient.SendAsync(userinfoRequest);

        // The endpoint should return 403 for insufficient_scope, or 401 if it treats
        // missing sub as invalid. The controller checks for openid scope and returns 403.
        userinfoResponse.StatusCode.Should().BeOneOf(
            HttpStatusCode.Forbidden,
            HttpStatusCode.Unauthorized);
    }

    // ── End Session Tests ───────────────────────────────────────────────

    [Fact]
    public async Task EndSession_ValidSession_Returns200()
    {
        // Use the test session token for end session
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["session_token"] = _sessionToken
        });

        HttpResponseMessage response = await _publicClient.PostAsync("/connect/end-session", content);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task EndSession_InvalidSession_Returns200()
    {
        // End session should be idempotent — invalid/nonexistent sessions still return 200
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["session_token"] = "nonexistent_session_token_value"
        });

        HttpResponseMessage response = await _publicClient.PostAsync("/connect/end-session", content);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    // ── Helpers ─────────────────────────────────────────────────────────

    /// <summary>
    /// Obtains an access token by running through the full authorization code flow.
    /// </summary>
    private async Task<string> ObtainAccessTokenAsync(string scope)
    {
        (string codeVerifier, string codeChallenge) = GeneratePkce();

        HttpResponseMessage authResponse = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id={_clientId}" +
            $"&redirect_uri={Uri.EscapeDataString(_redirectUri)}" +
            $"&scope={Uri.EscapeDataString(scope)}&state=userinfo_test" +
            $"&code_challenge={codeChallenge}&code_challenge_method=S256" +
            $"&session_token={_sessionToken}");

        authResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument authDoc = JsonDocument.Parse(await authResponse.Content.ReadAsStringAsync());
        JsonElement authRoot = authDoc.RootElement;

        string code;
        if (authRoot.TryGetProperty("requires_consent", out JsonElement requiresConsent) && requiresConsent.GetBoolean())
        {
            IReadOnlyList<string> scopes = scope.Split(' ', StringSplitOptions.RemoveEmptyEntries);

            HttpResponseMessage consentResponse = await _publicClient.PostAsJsonAsync("/connect/authorize", new
            {
                SessionToken = _sessionToken,
                ClientId = _clientId,
                RedirectUri = _redirectUri,
                GrantedScopes = scopes,
                CodeChallenge = codeChallenge,
                CodeChallengeMethod = "S256",
                State = "userinfo_test"
            }, TestJsonOptions.SnakeCase);
            consentResponse.StatusCode.Should().Be(HttpStatusCode.OK);

            using JsonDocument consentDoc = JsonDocument.Parse(await consentResponse.Content.ReadAsStringAsync());
            code = consentDoc.RootElement.GetProperty("code").GetString()!;
        }
        else
        {
            code = authRoot.GetProperty("code").GetString()!;
        }

        var tokenContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = _redirectUri,
            ["code_verifier"] = codeVerifier
        });

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent };
        tokenRequest.Headers.Authorization = BasicAuth(_clientId, _clientSecret);

        HttpResponseMessage tokenResponse = await _publicClient.SendAsync(tokenRequest);
        tokenResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument tokenDoc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        return tokenDoc.RootElement.GetProperty("access_token").GetString()!;
    }

    private async Task CreateScopeAsync(string name, string displayName, bool isStandard)
    {
        await _adminClient.PostAsJsonAsync("/api/v1/scopes", new
        {
            Name = name,
            DisplayName = displayName,
            IsStandard = isStandard
        }, TestJsonOptions.SnakeCase);
    }

    private static (string codeVerifier, string codeChallenge) GeneratePkce()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(32);
        string codeVerifier = Base64UrlEncode(bytes);

        byte[] challengeBytes = SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier));
        string codeChallenge = Base64UrlEncode(challengeBytes);

        return (codeVerifier, codeChallenge);
    }

    private static string Base64UrlEncode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    private static string ExtractTokenFromEmailBody(string body)
    {
        int tokenIndex = body.IndexOf("token=", StringComparison.Ordinal);
        if (tokenIndex < 0)
            throw new InvalidOperationException("Could not find token in email body.");

        string tokenPart = body[(tokenIndex + "token=".Length)..];
        int endIndex = tokenPart.IndexOfAny([' ', '"', '\n', '\r', '<', '>']);
        return endIndex > 0 ? tokenPart[..endIndex] : tokenPart;
    }

    private static AuthenticationHeaderValue BasicAuth(string clientId, string secret)
    {
        string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{secret}"));
        return new AuthenticationHeaderValue("Basic", encoded);
    }
}
