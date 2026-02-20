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
/// Integration tests for the OAuth 2.0 refresh_token grant type (RFC 6749 §6).
/// Covers token rotation, reuse detection, scope narrowing/widening, and client binding.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class RefreshTokenTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _adminClient = null!;
    private HttpClient _publicClient = null!;

    // Primary client
    private string _clientId = null!;
    private string _clientSecret = null!;
    private Guid _clientInternalId;
    private string _redirectUri = null!;

    // Secondary client (for wrong-client tests)
    private string _otherClientId = null!;
    private string _otherClientSecret = null!;

    // User session
    private string _sessionToken = null!;
    private Guid _userId;

    public RefreshTokenTests(GatekeeperWebApplicationFactory factory)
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

        // Create primary client
        HttpResponseMessage createClientResponse = await _adminClient.PostAsJsonAsync("/api/v1/clients", new
        {
            ClientName = $"Refresh Test Client {uniqueSuffix}",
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

        // Create secondary client
        HttpResponseMessage createOtherClientResponse = await _adminClient.PostAsJsonAsync("/api/v1/clients", new
        {
            ClientName = $"Other Client {uniqueSuffix}",
            ClientType = (int)ClientType.Confidential,
            RequireClientSecret = true,
            RequirePkce = false,
            AllowedGrantTypes = new[] { "authorization_code", "refresh_token" },
            AccessTokenLifetimeSeconds = 300,
            RefreshTokenLifetimeSeconds = 86400,
            AllowOfflineAccess = true
        }, TestJsonOptions.SnakeCase);
        createOtherClientResponse.EnsureSuccessStatusCode();

        using JsonDocument otherClientDoc = JsonDocument.Parse(await createOtherClientResponse.Content.ReadAsStringAsync());
        _otherClientId = otherClientDoc.RootElement.GetProperty("client").GetProperty("client_id").GetString()!;
        _otherClientSecret = otherClientDoc.RootElement.GetProperty("secret").GetString()!;

        // Add redirect URI and scopes via DB
        _redirectUri = $"https://refresh-{uniqueSuffix}.example.com/callback";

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
        string username = $"refresh_user_{uniqueSuffix}";
        string password = "SecurePassword123!";
        string email = $"refresh_{uniqueSuffix}@test.example.com";

        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password = password,
            DisplayName = "Refresh Test User"
        }, TestJsonOptions.SnakeCase);
        registerResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument registerDoc = JsonDocument.Parse(await registerResponse.Content.ReadAsStringAsync());
        _userId = Guid.Parse(registerDoc.RootElement.GetProperty("user_id").GetString()!);

        // Extract and use verification token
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

    // ── Refresh Token Tests ─────────────────────────────────────────────

    [Fact]
    public async Task RefreshToken_ValidToken_RotatesAndReturnsNewTokens()
    {
        string refreshToken = await ObtainRefreshTokenAsync("openid offline_access");

        // Refresh the token
        var refreshContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken
        });

        using var refreshRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = refreshContent };
        refreshRequest.Headers.Authorization = BasicAuth(_clientId, _clientSecret);

        HttpResponseMessage refreshResponse = await _publicClient.SendAsync(refreshRequest);

        refreshResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await refreshResponse.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("token_type").GetString().Should().Be("Bearer");
        root.GetProperty("expires_in").GetInt32().Should().BeGreaterThan(0);

        // New refresh token should be returned (rotation)
        string newRefreshToken = root.GetProperty("refresh_token").GetString()!;
        newRefreshToken.Should().NotBeNullOrEmpty();
        newRefreshToken.Should().NotBe(refreshToken, "refresh token should be rotated");
    }

    [Fact]
    public async Task RefreshToken_ExpiredToken_ReturnsError()
    {
        string refreshToken = await ObtainRefreshTokenAsync("openid offline_access");

        // Expire the token in the DB
        using (IServiceScope scope = _factory.Services.CreateScope())
        {
            GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
            string tokenHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(refreshToken)));
            RefreshToken? stored = db.RefreshTokens.FirstOrDefault(rt => rt.TokenHash == tokenHash);
            stored.Should().NotBeNull();
            stored!.ExpiresAt = DateTimeOffset.UtcNow.AddHours(-1);
            await db.SaveChangesAsync();
        }

        var refreshContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken
        });

        using var refreshRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = refreshContent };
        refreshRequest.Headers.Authorization = BasicAuth(_clientId, _clientSecret);

        HttpResponseMessage response = await _publicClient.SendAsync(refreshRequest);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");
    }

    [Fact]
    public async Task RefreshToken_ReusedToken_RevokesEntireFamily()
    {
        string refreshToken = await ObtainRefreshTokenAsync("openid offline_access");

        // First refresh — should succeed and rotate
        var firstContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken
        });

        using var firstRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = firstContent };
        firstRequest.Headers.Authorization = BasicAuth(_clientId, _clientSecret);

        HttpResponseMessage firstResponse = await _publicClient.SendAsync(firstRequest);
        firstResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument firstDoc = JsonDocument.Parse(await firstResponse.Content.ReadAsStringAsync());
        string newRefreshToken = firstDoc.RootElement.GetProperty("refresh_token").GetString()!;

        // Reuse the OLD token — should fail and revoke the family
        var reuseContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken
        });

        using var reuseRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = reuseContent };
        reuseRequest.Headers.Authorization = BasicAuth(_clientId, _clientSecret);

        HttpResponseMessage reuseResponse = await _publicClient.SendAsync(reuseRequest);

        reuseResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument reuseDoc = JsonDocument.Parse(await reuseResponse.Content.ReadAsStringAsync());
        reuseDoc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");

        // The NEW refresh token should now also be revoked (entire family revoked)
        var newTokenContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = newRefreshToken
        });

        using var newTokenRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = newTokenContent };
        newTokenRequest.Headers.Authorization = BasicAuth(_clientId, _clientSecret);

        HttpResponseMessage newTokenResponse = await _publicClient.SendAsync(newTokenRequest);

        newTokenResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument newTokenDoc = JsonDocument.Parse(await newTokenResponse.Content.ReadAsStringAsync());
        newTokenDoc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");
    }

    [Fact]
    public async Task RefreshToken_WrongClient_ReturnsError()
    {
        string refreshToken = await ObtainRefreshTokenAsync("openid offline_access");

        // Try to use the refresh token with a different client
        var refreshContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken
        });

        using var refreshRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = refreshContent };
        refreshRequest.Headers.Authorization = BasicAuth(_otherClientId, _otherClientSecret);

        HttpResponseMessage response = await _publicClient.SendAsync(refreshRequest);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");
    }

    [Fact]
    public async Task RefreshToken_DownscopedRequest_Succeeds()
    {
        // Obtain a refresh token with openid + profile + offline_access
        string refreshToken = await ObtainRefreshTokenAsync("openid profile offline_access");

        // Request refresh with fewer scopes (downscope)
        var refreshContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken,
            ["scope"] = "openid offline_access"
        });

        using var refreshRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = refreshContent };
        refreshRequest.Headers.Authorization = BasicAuth(_clientId, _clientSecret);

        HttpResponseMessage response = await _publicClient.SendAsync(refreshRequest);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task RefreshToken_UpscopedRequest_ReturnsError()
    {
        // Obtain a refresh token with openid + offline_access only
        string refreshToken = await ObtainRefreshTokenAsync("openid offline_access");

        // Request refresh with MORE scopes than original (upscope) — should fail
        var refreshContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken,
            ["scope"] = "openid profile email offline_access"
        });

        using var refreshRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = refreshContent };
        refreshRequest.Headers.Authorization = BasicAuth(_clientId, _clientSecret);

        HttpResponseMessage response = await _publicClient.SendAsync(refreshRequest);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_scope");
    }

    // ── Helpers ─────────────────────────────────────────────────────────

    /// <summary>
    /// Obtains a refresh token by running through the full authorization code flow.
    /// </summary>
    private async Task<string> ObtainRefreshTokenAsync(string scope)
    {
        (string codeVerifier, string codeChallenge) = GeneratePkce();

        // Authorize
        HttpResponseMessage authResponse = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id={_clientId}" +
            $"&redirect_uri={Uri.EscapeDataString(_redirectUri)}" +
            $"&scope={Uri.EscapeDataString(scope)}&state=refresh_test" +
            $"&code_challenge={codeChallenge}&code_challenge_method=S256" +
            $"&session_token={_sessionToken}");

        authResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        string authJson = await authResponse.Content.ReadAsStringAsync();
        using JsonDocument authDoc = JsonDocument.Parse(authJson);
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
                State = "refresh_test"
            }, TestJsonOptions.SnakeCase);
            consentResponse.StatusCode.Should().Be(HttpStatusCode.OK);

            using JsonDocument consentDoc = JsonDocument.Parse(await consentResponse.Content.ReadAsStringAsync());
            code = consentDoc.RootElement.GetProperty("code").GetString()!;
        }
        else
        {
            code = authRoot.GetProperty("code").GetString()!;
        }

        // Exchange code for tokens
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
        return tokenDoc.RootElement.GetProperty("refresh_token").GetString()!;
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
