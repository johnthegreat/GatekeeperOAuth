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
/// Integration tests for the OAuth 2.0 Authorization Code flow with PKCE (RFC 6749 §4.1, RFC 7636).
/// Covers authorization request validation, code exchange, PKCE verification, ID token issuance,
/// and refresh token issuance.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class AuthorizationCodeTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _adminClient = null!;
    private HttpClient _publicClient = null!;

    // Test client details — set during InitializeAsync
    private string _clientId = null!;
    private string _clientSecret = null!;
    private Guid _clientInternalId;
    private string _redirectUri = null!;

    // Test user details — set during InitializeAsync
    private string _sessionToken = null!;
    private Guid _userId;

    public AuthorizationCodeTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    public async Task InitializeAsync()
    {
        _adminClient = _factory.CreateAdminClient();
        _publicClient = _factory.CreatePublicClient();

        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];

        // Create scopes via admin API
        await CreateScopeAsync("openid", "OpenID", isStandard: true);
        await CreateScopeAsync("profile", "Profile", isStandard: true);
        await CreateScopeAsync("email", "Email", isStandard: true);
        await CreateScopeAsync("offline_access", "Offline Access", isStandard: true);

        // Create a confidential client via admin API
        HttpResponseMessage createClientResponse = await _adminClient.PostAsJsonAsync("/api/v1/clients", new
        {
            ClientName = $"AuthCode Test Client {uniqueSuffix}",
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

        // Add redirect URIs and scopes to the client via direct DB access
        _redirectUri = $"https://app-{uniqueSuffix}.example.com/callback";

        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();

        db.ClientRedirectUris.Add(new ClientRedirectUri
        {
            Id = Guid.NewGuid(),
            ClientId = _clientInternalId,
            Uri = _redirectUri,
            CreatedAt = DateTimeOffset.UtcNow
        });

        // Link scopes to client
        List<Scope> allScopes = db.Scopes.ToList();
        foreach (Scope s in allScopes.Where(s => s.Name is "openid" or "profile" or "email" or "offline_access"))
        {
            // Avoid duplicates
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

        // Register a user
        string username = $"authcode_user_{uniqueSuffix}";
        string password = "SecurePassword123!";
        string email = $"authcode_{uniqueSuffix}@test.example.com";

        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password = password,
            DisplayName = "AuthCode Test User"
        }, TestJsonOptions.SnakeCase);
        registerResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument registerDoc = JsonDocument.Parse(await registerResponse.Content.ReadAsStringAsync());
        _userId = Guid.Parse(registerDoc.RootElement.GetProperty("user_id").GetString()!);

        // Extract verification token from test notification provider
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        (string _, string _, string body) = notifications.SentMessages
            .First(m => m.Recipient == email && m.Subject.Contains("Verify", StringComparison.OrdinalIgnoreCase));
        string verificationToken = ExtractTokenFromEmailBody(body);

        // Verify email
        HttpResponseMessage verifyResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/verify-email", new
        {
            Token = verificationToken
        }, TestJsonOptions.SnakeCase);
        verifyResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Login to get session token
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

    // ── Authorization Request Tests ─────────────────────────────────────

    [Fact]
    public async Task AuthorizeRequest_ValidParams_RequiresLogin()
    {
        // Without a session token, the authorize endpoint should indicate login is required
        (string codeVerifier, string codeChallenge) = GeneratePkce();

        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id={_clientId}" +
            $"&redirect_uri={Uri.EscapeDataString(_redirectUri)}" +
            $"&scope=openid%20profile&state=test_state" +
            $"&code_challenge={codeChallenge}&code_challenge_method=S256");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("requires_login").GetBoolean().Should().BeTrue();
        doc.RootElement.GetProperty("client_name").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task AuthorizeRequest_InvalidClient_ReturnsError()
    {
        HttpResponseMessage response = await _publicClient.GetAsync(
            "/connect/authorize?response_type=code&client_id=nonexistent_client" +
            "&redirect_uri=https://example.com/callback&scope=openid");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_client");
    }

    [Fact]
    public async Task AuthorizeRequest_InvalidRedirectUri_ReturnsError()
    {
        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id={_clientId}" +
            "&redirect_uri=https://evil.example.com/callback&scope=openid");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_redirect_uri");
    }

    [Fact]
    public async Task AuthorizeRequest_MissingPkce_WhenRequired_ReturnsError()
    {
        // Client has RequirePkce=true, so missing code_challenge should fail
        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id={_clientId}" +
            $"&redirect_uri={Uri.EscapeDataString(_redirectUri)}&scope=openid" +
            $"&session_token={_sessionToken}");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_request");
        doc.RootElement.GetProperty("error_description").GetString()
            .Should().Contain("code_challenge");
    }

    // ── Code Exchange Tests ─────────────────────────────────────────────

    [Fact]
    public async Task AuthCodeGrant_ValidCode_ReturnsTokens()
    {
        (string codeVerifier, string codeChallenge) = GeneratePkce();
        string code = await ObtainAuthorizationCodeAsync("openid profile", codeChallenge);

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

        using JsonDocument doc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("token_type").GetString().Should().Be("Bearer");
        root.GetProperty("expires_in").GetInt32().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task AuthCodeGrant_ExpiredCode_ReturnsError()
    {
        (string codeVerifier, string codeChallenge) = GeneratePkce();
        string code = await ObtainAuthorizationCodeAsync("openid", codeChallenge);

        // Expire the code by manipulating the DB
        using (IServiceScope scope = _factory.Services.CreateScope())
        {
            GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
            string codeHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(code)));
            AuthorizationCode? authCode = db.AuthorizationCodes
                .FirstOrDefault(ac => ac.CodeHash == codeHash);

            authCode.Should().NotBeNull();
            authCode!.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-5);
            await db.SaveChangesAsync();
        }

        // Try to exchange expired code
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

        tokenResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");
    }

    [Fact]
    public async Task AuthCodeGrant_CodeReuse_ReturnsError()
    {
        (string codeVerifier, string codeChallenge) = GeneratePkce();
        string code = await ObtainAuthorizationCodeAsync("openid", codeChallenge);

        // First exchange — should succeed
        var tokenContent1 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = _redirectUri,
            ["code_verifier"] = codeVerifier
        });

        using var tokenRequest1 = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent1 };
        tokenRequest1.Headers.Authorization = BasicAuth(_clientId, _clientSecret);

        HttpResponseMessage firstResponse = await _publicClient.SendAsync(tokenRequest1);
        firstResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Second exchange — same code — should fail
        var tokenContent2 = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = _redirectUri,
            ["code_verifier"] = codeVerifier
        });

        using var tokenRequest2 = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent2 };
        tokenRequest2.Headers.Authorization = BasicAuth(_clientId, _clientSecret);

        HttpResponseMessage secondResponse = await _publicClient.SendAsync(tokenRequest2);

        secondResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await secondResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");
    }

    [Fact]
    public async Task AuthCodeGrant_PkceFailure_ReturnsError()
    {
        (string _, string codeChallenge) = GeneratePkce();
        string code = await ObtainAuthorizationCodeAsync("openid", codeChallenge);

        // Use a completely wrong code_verifier
        var tokenContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = _redirectUri,
            ["code_verifier"] = "totally_wrong_verifier_that_wont_match_the_challenge_at_all_abc"
        });

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent };
        tokenRequest.Headers.Authorization = BasicAuth(_clientId, _clientSecret);

        HttpResponseMessage tokenResponse = await _publicClient.SendAsync(tokenRequest);

        tokenResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");
        doc.RootElement.GetProperty("error_description").GetString()
            .Should().Contain("PKCE");
    }

    [Fact]
    public async Task AuthCodeGrant_WithOpenidScope_ReturnsIdToken()
    {
        (string codeVerifier, string codeChallenge) = GeneratePkce();
        string code = await ObtainAuthorizationCodeAsync("openid profile email", codeChallenge);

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

        using JsonDocument doc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("id_token").GetString().Should().NotBeNullOrEmpty();

        // id_token should be a JWT (three base64 parts separated by dots)
        string idToken = root.GetProperty("id_token").GetString()!;
        idToken.Split('.').Length.Should().Be(3, "ID token should be a JWT with 3 parts");
    }

    [Fact]
    public async Task AuthCodeGrant_WithOfflineAccess_ReturnsRefreshToken()
    {
        (string codeVerifier, string codeChallenge) = GeneratePkce();
        string code = await ObtainAuthorizationCodeAsync("openid offline_access", codeChallenge);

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

        using JsonDocument doc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("refresh_token").GetString().Should().NotBeNullOrEmpty();
    }

    // ── Helpers ─────────────────────────────────────────────────────────

    /// <summary>
    /// Obtains an authorization code via the authorize endpoint using the test session.
    /// Handles the consent step (POST /connect/authorize) automatically.
    /// </summary>
    private async Task<string> ObtainAuthorizationCodeAsync(string scope, string codeChallenge)
    {
        // First, try GET /connect/authorize with the session
        HttpResponseMessage authResponse = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id={_clientId}" +
            $"&redirect_uri={Uri.EscapeDataString(_redirectUri)}" +
            $"&scope={Uri.EscapeDataString(scope)}&state=test_state" +
            $"&code_challenge={codeChallenge}&code_challenge_method=S256" +
            $"&session_token={_sessionToken}");

        authResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument authDoc = JsonDocument.Parse(await authResponse.Content.ReadAsStringAsync());
        JsonElement authRoot = authDoc.RootElement;

        // If consent is required, complete it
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
                State = "test_state"
            }, TestJsonOptions.SnakeCase);

            consentResponse.StatusCode.Should().Be(HttpStatusCode.OK);

            using JsonDocument consentDoc = JsonDocument.Parse(await consentResponse.Content.ReadAsStringAsync());
            return consentDoc.RootElement.GetProperty("code").GetString()!;
        }

        // If code was issued directly (consent already granted)
        if (authRoot.TryGetProperty("code", out JsonElement codeElement))
        {
            return codeElement.GetString()!;
        }

        throw new InvalidOperationException(
            $"Unexpected authorize response: {await authResponse.Content.ReadAsStringAsync()}");
    }

    private async Task CreateScopeAsync(string name, string displayName, bool isStandard)
    {
        await _adminClient.PostAsJsonAsync("/api/v1/scopes", new
        {
            Name = name,
            DisplayName = displayName,
            IsStandard = isStandard
        }, TestJsonOptions.SnakeCase);
        // Ignore duplicate errors — scopes may already exist from other tests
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
        // The email body contains a URL with token= parameter
        int tokenIndex = body.IndexOf("token=", StringComparison.Ordinal);
        if (tokenIndex < 0)
            throw new InvalidOperationException("Could not find token in email body.");

        string tokenPart = body[(tokenIndex + "token=".Length)..];
        // Token ends at whitespace, quote, or end of string
        int endIndex = tokenPart.IndexOfAny([' ', '"', '\n', '\r', '<', '>']);
        return endIndex > 0 ? tokenPart[..endIndex] : tokenPart;
    }

    private static AuthenticationHeaderValue BasicAuth(string clientId, string secret)
    {
        string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{secret}"));
        return new AuthenticationHeaderValue("Basic", encoded);
    }
}
