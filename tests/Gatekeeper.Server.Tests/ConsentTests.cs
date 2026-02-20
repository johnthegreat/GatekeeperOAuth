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
/// Integration tests for the consent flow within the OAuth 2.0 authorization endpoint.
/// Validates that consent is required when not previously granted, that explicit consent
/// leads to code issuance, and that the POST /connect/authorize completes the flow.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class ConsentTests : IAsyncLifetime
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

    public ConsentTests(GatekeeperWebApplicationFactory factory)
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

        // Create client
        HttpResponseMessage createClientResponse = await _adminClient.PostAsJsonAsync("/api/v1/clients", new
        {
            ClientName = $"Consent Test Client {uniqueSuffix}",
            ClientType = (int)ClientType.Confidential,
            RequireClientSecret = true,
            RequirePkce = true,
            AllowedGrantTypes = new[] { "authorization_code" },
            AccessTokenLifetimeSeconds = 300
        }, TestJsonOptions.SnakeCase);
        createClientResponse.EnsureSuccessStatusCode();

        using JsonDocument clientDoc = JsonDocument.Parse(await createClientResponse.Content.ReadAsStringAsync());
        _clientId = clientDoc.RootElement.GetProperty("client").GetProperty("client_id").GetString()!;
        _clientSecret = clientDoc.RootElement.GetProperty("secret").GetString()!;
        _clientInternalId = Guid.Parse(clientDoc.RootElement.GetProperty("client").GetProperty("id").GetString()!);

        _redirectUri = $"https://consent-{uniqueSuffix}.example.com/callback";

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
        foreach (Scope s in allScopes.Where(s => s.Name is "openid" or "profile" or "email"))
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
        string username = $"consent_user_{uniqueSuffix}";
        string password = "SecurePassword123!";
        string email = $"consent_{uniqueSuffix}@test.example.com";

        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password = password,
            DisplayName = "Consent Test User"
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

    // ── Consent Tests ───────────────────────────────────────────────────

    [Fact]
    public async Task Authorize_NoConsent_RequiresConsent()
    {
        // User has NOT previously granted consent for this client+scopes.
        // The authorize endpoint should return requires_consent=true.
        (string _, string codeChallenge) = GeneratePkce();

        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id={_clientId}" +
            $"&redirect_uri={Uri.EscapeDataString(_redirectUri)}" +
            $"&scope=openid%20profile%20email&state=consent_test" +
            $"&code_challenge={codeChallenge}&code_challenge_method=S256" +
            $"&session_token={_sessionToken}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("requires_consent").GetBoolean().Should().BeTrue();
        root.GetProperty("client_name").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("requested_scopes").GetArrayLength().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task Authorize_WithConsent_IssuesCode()
    {
        // First, grant consent, then on a subsequent authorize call with the same
        // scopes, the endpoint should issue a code directly.
        (string codeVerifier1, string codeChallenge1) = GeneratePkce();
        string[] scopes = ["openid", "profile"];

        // Grant consent via POST /connect/authorize
        HttpResponseMessage consentResponse = await _publicClient.PostAsJsonAsync("/connect/authorize", new
        {
            SessionToken = _sessionToken,
            ClientId = _clientId,
            RedirectUri = _redirectUri,
            GrantedScopes = scopes,
            CodeChallenge = codeChallenge1,
            CodeChallengeMethod = "S256",
            State = "consent_granted"
        }, TestJsonOptions.SnakeCase);
        consentResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument consentDoc = JsonDocument.Parse(await consentResponse.Content.ReadAsStringAsync());
        consentDoc.RootElement.GetProperty("code").GetString().Should().NotBeNullOrEmpty();

        // Now do a new authorize request with the same scopes — should issue code directly
        (string codeVerifier2, string codeChallenge2) = GeneratePkce();

        HttpResponseMessage secondAuth = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id={_clientId}" +
            $"&redirect_uri={Uri.EscapeDataString(_redirectUri)}" +
            $"&scope=openid%20profile&state=consent_second" +
            $"&code_challenge={codeChallenge2}&code_challenge_method=S256" +
            $"&session_token={_sessionToken}");

        secondAuth.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument secondDoc = JsonDocument.Parse(await secondAuth.Content.ReadAsStringAsync());
        JsonElement secondRoot = secondDoc.RootElement;

        // Should have a code (not requires_consent) because consent was already granted
        secondRoot.TryGetProperty("code", out JsonElement codeElement).Should().BeTrue(
            "consent was previously granted, so the endpoint should issue a code directly");
        codeElement.GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task CompleteAuthorize_GrantsConsentAndIssuesCode()
    {
        (string codeVerifier, string codeChallenge) = GeneratePkce();
        string[] scopes = ["openid", "email"];

        // POST /connect/authorize to grant consent and get a code
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync("/connect/authorize", new
        {
            SessionToken = _sessionToken,
            ClientId = _clientId,
            RedirectUri = _redirectUri,
            GrantedScopes = scopes,
            CodeChallenge = codeChallenge,
            CodeChallengeMethod = "S256",
            Nonce = "test_nonce_12345",
            State = "complete_authorize_test"
        }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("code").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("state").GetString().Should().Be("complete_authorize_test");
        root.GetProperty("redirect_uri").GetString().Should().Be(_redirectUri);

        // Verify the code is valid by exchanging it
        string code = root.GetProperty("code").GetString()!;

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
        tokenDoc.RootElement.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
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
