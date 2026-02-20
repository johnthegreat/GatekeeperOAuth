using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// End-to-end integration test covering the full OIDC Authorization Code flow:
/// 1. Create client via admin API
/// 2. Register user
/// 3. Verify email
/// 4. Login
/// 5. Authorize with PKCE -> requires_consent
/// 6. Grant consent -> code
/// 7. Exchange code -> tokens (access_token, id_token, refresh_token)
/// 8. Userinfo -> claims
/// 9. Refresh -> new tokens
/// 10. End session
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class EndToEndOidcFlowTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _adminClient = null!;
    private HttpClient _publicClient = null!;

    public EndToEndOidcFlowTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    public async Task InitializeAsync()
    {
        _adminClient = _factory.CreateAdminClient();
        _publicClient = _factory.CreatePublicClient();

        // Pre-create standard scopes via admin API
        await CreateScopeAsync("openid", "OpenID", isStandard: true);
        await CreateScopeAsync("profile", "Profile", isStandard: true);
        await CreateScopeAsync("email", "Email", isStandard: true);
        await CreateScopeAsync("offline_access", "Offline Access", isStandard: true);
    }

    public Task DisposeAsync() => Task.CompletedTask;

    [Fact]
    public async Task FullOidcFlow_EndToEnd()
    {
        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];
        string redirectUri = $"https://e2e-{uniqueSuffix}.example.com/callback";

        // ──────────────────────────────────────────────────────────────
        // Step 1: Create client via admin API
        // ──────────────────────────────────────────────────────────────
        HttpResponseMessage createClientResponse = await _adminClient.PostAsJsonAsync("/api/v1/clients", new
        {
            ClientName = $"E2E OIDC Client {uniqueSuffix}",
            ClientType = (int)ClientType.Confidential,
            RequireClientSecret = true,
            RequirePkce = true,
            AllowedGrantTypes = new[] { "authorization_code", "refresh_token" },
            AccessTokenLifetimeSeconds = 300,
            RefreshTokenLifetimeSeconds = 86400,
            AllowOfflineAccess = true
        }, TestJsonOptions.SnakeCase);
        createClientResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument clientDoc = JsonDocument.Parse(await createClientResponse.Content.ReadAsStringAsync());
        string clientId = clientDoc.RootElement.GetProperty("client").GetProperty("client_id").GetString()!;
        string clientSecret = clientDoc.RootElement.GetProperty("secret").GetString()!;
        Guid clientInternalId = Guid.Parse(clientDoc.RootElement.GetProperty("client").GetProperty("id").GetString()!);

        clientId.Should().NotBeNullOrEmpty("admin API should return a client_id");
        clientSecret.Should().NotBeNullOrEmpty("admin API should return a secret for confidential clients");

        // Add redirect URI and scopes via direct DB access
        using (IServiceScope scope = _factory.Services.CreateScope())
        {
            GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();

            db.ClientRedirectUris.Add(new ClientRedirectUri
            {
                Id = Guid.NewGuid(),
                ClientId = clientInternalId,
                Uri = redirectUri,
                CreatedAt = DateTimeOffset.UtcNow
            });

            List<Scope> allScopes = db.Scopes.ToList();
            foreach (Scope s in allScopes.Where(s => s.Name is "openid" or "profile" or "email" or "offline_access"))
            {
                bool exists = db.ClientScopes.Any(cs => cs.ClientId == clientInternalId && cs.ScopeId == s.Id);
                if (!exists)
                {
                    db.ClientScopes.Add(new ClientScope
                    {
                        Id = Guid.NewGuid(),
                        ClientId = clientInternalId,
                        ScopeId = s.Id,
                        CreatedAt = DateTimeOffset.UtcNow
                    });
                }
            }

            await db.SaveChangesAsync();
        }

        // ──────────────────────────────────────────────────────────────
        // Step 2: Register user
        // ──────────────────────────────────────────────────────────────
        string username = $"e2e_user_{uniqueSuffix}";
        string password = "E2eSecurePassword123!";
        string email = $"e2e_{uniqueSuffix}@test.example.com";

        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password = password,
            DisplayName = "E2E Test User"
        }, TestJsonOptions.SnakeCase);
        registerResponse.StatusCode.Should().Be(HttpStatusCode.Created,
            "user registration should succeed");

        using JsonDocument registerDoc = JsonDocument.Parse(await registerResponse.Content.ReadAsStringAsync());
        string userId = registerDoc.RootElement.GetProperty("user_id").GetString()!;
        registerDoc.RootElement.GetProperty("status").GetString().Should().Be("PendingVerification");

        // ──────────────────────────────────────────────────────────────
        // Step 3: Verify email
        // ──────────────────────────────────────────────────────────────
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        (string _, string _, string verifyEmailBody) = notifications.SentMessages
            .First(m => m.Recipient == email && m.Subject.Contains("Verify", StringComparison.OrdinalIgnoreCase));

        string verificationToken = ExtractTokenFromEmailBody(verifyEmailBody);
        verificationToken.Should().NotBeNullOrEmpty("verification email should contain a token");

        HttpResponseMessage verifyResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/verify-email", new
        {
            Token = verificationToken
        }, TestJsonOptions.SnakeCase);
        verifyResponse.StatusCode.Should().Be(HttpStatusCode.OK,
            "email verification should succeed with valid token");

        // ──────────────────────────────────────────────────────────────
        // Step 4: Login
        // ──────────────────────────────────────────────────────────────
        HttpResponseMessage loginResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = username,
            Password = password
        }, TestJsonOptions.SnakeCase);
        loginResponse.StatusCode.Should().Be(HttpStatusCode.OK,
            "login should succeed after email verification");

        using JsonDocument loginDoc = JsonDocument.Parse(await loginResponse.Content.ReadAsStringAsync());
        string sessionToken = loginDoc.RootElement.GetProperty("session_token").GetString()!;
        sessionToken.Should().NotBeNullOrEmpty("login should return a session token");

        // ──────────────────────────────────────────────────────────────
        // Step 5: Authorize with PKCE -> requires_consent
        // ──────────────────────────────────────────────────────────────
        (string codeVerifier, string codeChallenge) = GeneratePkce();
        string requestedScope = "openid profile email offline_access";

        HttpResponseMessage authorizeResponse = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id={clientId}" +
            $"&redirect_uri={Uri.EscapeDataString(redirectUri)}" +
            $"&scope={Uri.EscapeDataString(requestedScope)}&state=e2e_state_123" +
            $"&code_challenge={codeChallenge}&code_challenge_method=S256" +
            $"&nonce=e2e_nonce_456" +
            $"&session_token={sessionToken}");

        authorizeResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument authorizeDoc = JsonDocument.Parse(await authorizeResponse.Content.ReadAsStringAsync());
        JsonElement authorizeRoot = authorizeDoc.RootElement;

        authorizeRoot.GetProperty("requires_consent").GetBoolean().Should().BeTrue(
            "first authorization request should require consent");
        authorizeRoot.GetProperty("client_name").GetString().Should().Contain("E2E OIDC Client");

        // ──────────────────────────────────────────────────────────────
        // Step 6: Grant consent -> code
        // ──────────────────────────────────────────────────────────────
        string[] grantedScopes = ["openid", "profile", "email", "offline_access"];

        HttpResponseMessage consentResponse = await _publicClient.PostAsJsonAsync("/connect/authorize", new
        {
            SessionToken = sessionToken,
            ClientId = clientId,
            RedirectUri = redirectUri,
            GrantedScopes = grantedScopes,
            CodeChallenge = codeChallenge,
            CodeChallengeMethod = "S256",
            Nonce = "e2e_nonce_456",
            State = "e2e_state_123"
        }, TestJsonOptions.SnakeCase);

        consentResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument consentDoc = JsonDocument.Parse(await consentResponse.Content.ReadAsStringAsync());
        JsonElement consentRoot = consentDoc.RootElement;

        string authorizationCode = consentRoot.GetProperty("code").GetString()!;
        authorizationCode.Should().NotBeNullOrEmpty("consent grant should return an authorization code");
        consentRoot.GetProperty("state").GetString().Should().Be("e2e_state_123");
        consentRoot.GetProperty("redirect_uri").GetString().Should().Be(redirectUri);

        // ──────────────────────────────────────────────────────────────
        // Step 7: Exchange code -> tokens
        // ──────────────────────────────────────────────────────────────
        var tokenContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = authorizationCode,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = codeVerifier
        });

        using var tokenRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = tokenContent };
        tokenRequest.Headers.Authorization = BasicAuth(clientId, clientSecret);

        HttpResponseMessage tokenResponse = await _publicClient.SendAsync(tokenRequest);

        tokenResponse.StatusCode.Should().Be(HttpStatusCode.OK,
            "code exchange should succeed with valid PKCE verifier");

        using JsonDocument tokenDoc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        JsonElement tokenRoot = tokenDoc.RootElement;

        string accessToken = tokenRoot.GetProperty("access_token").GetString()!;
        accessToken.Should().NotBeNullOrEmpty("token response should include an access token");

        tokenRoot.GetProperty("token_type").GetString().Should().Be("Bearer");
        tokenRoot.GetProperty("expires_in").GetInt32().Should().BeGreaterThan(0);

        string idToken = tokenRoot.GetProperty("id_token").GetString()!;
        idToken.Should().NotBeNullOrEmpty("token response should include an ID token when openid scope is granted");
        idToken.Split('.').Length.Should().Be(3, "ID token should be a valid JWT");

        string refreshToken = tokenRoot.GetProperty("refresh_token").GetString()!;
        refreshToken.Should().NotBeNullOrEmpty("token response should include a refresh token when offline_access is granted");

        // ──────────────────────────────────────────────────────────────
        // Step 8: Userinfo -> claims
        // ──────────────────────────────────────────────────────────────
        using var userinfoRequest = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        userinfoRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        HttpResponseMessage userinfoResponse = await _publicClient.SendAsync(userinfoRequest);

        userinfoResponse.StatusCode.Should().Be(HttpStatusCode.OK,
            "userinfo endpoint should accept a valid bearer token");

        using JsonDocument userinfoDoc = JsonDocument.Parse(await userinfoResponse.Content.ReadAsStringAsync());
        JsonElement userinfoRoot = userinfoDoc.RootElement;

        userinfoRoot.GetProperty("sub").GetString().Should().Be(userId,
            "userinfo sub claim should match the registered user ID");

        // ──────────────────────────────────────────────────────────────
        // Step 9: Refresh -> new tokens
        // ──────────────────────────────────────────────────────────────
        var refreshContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken
        });

        using var refreshRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = refreshContent };
        refreshRequest.Headers.Authorization = BasicAuth(clientId, clientSecret);

        HttpResponseMessage refreshResponse = await _publicClient.SendAsync(refreshRequest);

        refreshResponse.StatusCode.Should().Be(HttpStatusCode.OK,
            "refresh token grant should succeed");

        using JsonDocument refreshDoc = JsonDocument.Parse(await refreshResponse.Content.ReadAsStringAsync());
        JsonElement refreshRoot = refreshDoc.RootElement;

        string newAccessToken = refreshRoot.GetProperty("access_token").GetString()!;
        newAccessToken.Should().NotBeNullOrEmpty("refresh should issue a new access token");
        newAccessToken.Should().NotBe(accessToken, "refreshed access token should be different");

        string newRefreshToken = refreshRoot.GetProperty("refresh_token").GetString()!;
        newRefreshToken.Should().NotBeNullOrEmpty("refresh should issue a new refresh token (rotation)");
        newRefreshToken.Should().NotBe(refreshToken, "refreshed refresh token should be rotated");

        // Verify new access token works on userinfo
        using var newUserinfoRequest = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        newUserinfoRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", newAccessToken);

        HttpResponseMessage newUserinfoResponse = await _publicClient.SendAsync(newUserinfoRequest);
        newUserinfoResponse.StatusCode.Should().Be(HttpStatusCode.OK,
            "new access token from refresh should work on userinfo");

        // ──────────────────────────────────────────────────────────────
        // Step 10: End session
        // ──────────────────────────────────────────────────────────────
        var endSessionContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["session_token"] = sessionToken
        });

        HttpResponseMessage endSessionResponse = await _publicClient.PostAsync("/connect/end-session", endSessionContent);

        endSessionResponse.StatusCode.Should().Be(HttpStatusCode.OK,
            "end session should succeed");

        // Verify the session is no longer valid by trying to authorize again
        (string _, string newCodeChallenge) = GeneratePkce();

        HttpResponseMessage postLogoutAuthorize = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id={clientId}" +
            $"&redirect_uri={Uri.EscapeDataString(redirectUri)}" +
            $"&scope=openid&state=post_logout" +
            $"&code_challenge={newCodeChallenge}&code_challenge_method=S256" +
            $"&session_token={sessionToken}");

        postLogoutAuthorize.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument postLogoutDoc = JsonDocument.Parse(await postLogoutAuthorize.Content.ReadAsStringAsync());
        postLogoutDoc.RootElement.GetProperty("requires_login").GetBoolean().Should().BeTrue(
            "authorize should require login after session is ended");
    }

    // ── Helpers ─────────────────────────────────────────────────────────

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
