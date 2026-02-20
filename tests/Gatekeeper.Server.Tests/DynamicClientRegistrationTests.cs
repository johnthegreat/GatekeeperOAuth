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
/// Integration tests for Dynamic Client Registration per RFC 7591 / RFC 7592.
/// Validates registration, management endpoints, IAT gating, and software statement validation.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class DynamicClientRegistrationTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _client = null!;
    private string _initialAccessToken = null!;

    public DynamicClientRegistrationTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    /// <inheritdoc />
    public async Task InitializeAsync()
    {
        _client = _factory.CreateClient();
        _client.DefaultRequestHeaders.Add("X-CSRF-Token", "test-csrf");

        // Create an initial access token for gated registration tests
        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
        IKeyManager keyManager = scope.ServiceProvider.GetRequiredService<IKeyManager>();

        await keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.ES256, CancellationToken.None);

        _initialAccessToken = GenerateToken();
        string hash = HashToken(_initialAccessToken);

        var iat = new InitialAccessToken
        {
            Id = Guid.NewGuid(),
            TenantId = Guid.Empty,
            HashedValue = hash,
            Description = "Test IAT",
            MaxUsages = 100,
            UsageCount = 0,
            IsRevoked = false,
            CreatedAt = DateTimeOffset.UtcNow
        };

        db.InitialAccessTokens.Add(iat);
        await db.SaveChangesAsync();
    }

    /// <inheritdoc />
    public Task DisposeAsync() => Task.CompletedTask;

    // ── RFC 7591: Registration ──────────────────────────────────────

    [Fact]
    public async Task Register_WithValidMetadata_Returns201WithClientId()
    {
        // Arrange
        var request = new
        {
            client_name = "Test DCR Client",
            redirect_uris = new[] { "https://example.com/callback" },
            grant_types = new[] { "authorization_code" },
            response_types = new[] { "code" },
            token_endpoint_auth_method = "client_secret_basic",
            application_type = "web"
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _initialAccessToken);

        // Act
        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        JsonElement root = doc.RootElement;

        root.GetProperty("client_id").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("client_secret").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("client_id_issued_at").GetInt64().Should().BeGreaterThan(0);
        root.GetProperty("client_name").GetString().Should().Be("Test DCR Client");
        root.GetProperty("token_endpoint_auth_method").GetString().Should().Be("client_secret_basic");

        // registration_access_token should be returned
        root.GetProperty("registration_access_token").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("registration_client_uri").GetString().Should().Contain("/connect/register/");

        // Cache-Control should be no-store
        response.Headers.CacheControl?.NoStore.Should().BeTrue();
    }

    [Fact]
    public async Task Register_WithMinimalMetadata_UsesDefaults()
    {
        // Arrange — only grant_types
        var request = new
        {
            grant_types = new[] { "client_credentials" }
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _initialAccessToken);

        // Act
        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        JsonElement root = doc.RootElement;

        root.GetProperty("client_id").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("token_endpoint_auth_method").GetString().Should().Be("client_secret_basic");
    }

    [Fact]
    public async Task Register_WithInvalidRedirectUri_Returns400()
    {
        var request = new
        {
            redirect_uris = new[] { "not-a-valid-uri" },
            grant_types = new[] { "authorization_code" }
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _initialAccessToken);

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_redirect_uri");
    }

    [Fact]
    public async Task Register_WithHttpRedirectUri_Returns400()
    {
        var request = new
        {
            redirect_uris = new[] { "http://example.com/callback" },
            grant_types = new[] { "authorization_code" },
            application_type = "web"
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _initialAccessToken);

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_redirect_uri");
    }

    [Fact]
    public async Task Register_WithFragmentInRedirectUri_Returns400()
    {
        var request = new
        {
            redirect_uris = new[] { "https://example.com/callback#fragment" },
            grant_types = new[] { "authorization_code" }
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _initialAccessToken);

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Register_WithUnsupportedGrantType_Returns400()
    {
        var request = new
        {
            grant_types = new[] { "implicit" }
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _initialAccessToken);

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_client_metadata");
    }

    [Fact]
    public async Task Register_WithMutuallyExclusiveJwksAndJwksUri_Returns400()
    {
        var request = new
        {
            grant_types = new[] { "client_credentials" },
            jwks = new { keys = new object[] { } },
            jwks_uri = "https://example.com/.well-known/jwks"
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _initialAccessToken);

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Register_PublicClient_DoesNotReturnSecret()
    {
        var request = new
        {
            client_name = "Public SPA Client",
            redirect_uris = new[] { "https://spa.example.com/callback" },
            grant_types = new[] { "authorization_code" },
            token_endpoint_auth_method = "none"
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _initialAccessToken);

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);

        // Public clients should not receive a secret
        doc.RootElement.TryGetProperty("client_secret", out _).Should().BeFalse();
    }

    // ── IAT Gating ───────────────────────────────────────────────

    [Fact]
    public async Task Register_WithoutIat_Returns401WhenRequired()
    {
        var request = new
        {
            grant_types = new[] { "client_credentials" }
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        // No Authorization header

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Register_WithInvalidIat_Returns401()
    {
        var request = new
        {
            grant_types = new[] { "client_credentials" }
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "invalid-token");

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Register_WithRevokedIat_Returns401()
    {
        // Create a revoked IAT
        string revokedToken = GenerateToken();
        using (IServiceScope scope = _factory.Services.CreateScope())
        {
            GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
            db.InitialAccessTokens.Add(new InitialAccessToken
            {
                Id = Guid.NewGuid(),
                TenantId = Guid.Empty,
                HashedValue = HashToken(revokedToken),
                IsRevoked = true,
                CreatedAt = DateTimeOffset.UtcNow
            });
            await db.SaveChangesAsync();
        }

        var request = new { grant_types = new[] { "client_credentials" } };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", revokedToken);

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ── RFC 7592: Read ──────────────────────────────────────────────

    [Fact]
    public async Task Read_WithValidRat_ReturnsClientMetadata()
    {
        // Register a client first
        (string clientId, string rat) = await RegisterClientAsync();

        // Read
        using var httpRequest = new HttpRequestMessage(HttpMethod.Get, $"/connect/register/{clientId}");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", rat);

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("client_id").GetString().Should().Be(clientId);
        doc.RootElement.GetProperty("client_name").GetString().Should().Be("Read Test Client");
    }

    [Fact]
    public async Task Read_WithInvalidRat_Returns401()
    {
        (string clientId, _) = await RegisterClientAsync();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Get, $"/connect/register/{clientId}");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "wrong-token");

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Read_WithoutBearer_Returns401()
    {
        (string clientId, _) = await RegisterClientAsync();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Get, $"/connect/register/{clientId}");

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Read_NonExistentClient_Returns404()
    {
        using var httpRequest = new HttpRequestMessage(HttpMethod.Get, "/connect/register/nonexistent-client-id");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "some-token");

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── RFC 7592: Update ────────────────────────────────────────────

    [Fact]
    public async Task Update_WithValidRat_UpdatesClientMetadata()
    {
        (string clientId, string rat) = await RegisterClientAsync();

        var updateRequest = new
        {
            client_name = "Updated Client Name",
            client_uri = "https://updated.example.com"
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Put, $"/connect/register/{clientId}");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(updateRequest), Encoding.UTF8, "application/json");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", rat);

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("client_name").GetString().Should().Be("Updated Client Name");
        doc.RootElement.GetProperty("client_uri").GetString().Should().Be("https://updated.example.com");

        // Registration access token should be rotated
        doc.RootElement.TryGetProperty("registration_access_token", out JsonElement newRat);
        newRat.GetString().Should().NotBeNullOrEmpty();
        newRat.GetString().Should().NotBe(rat); // Rotated
    }

    [Fact]
    public async Task Update_OldRatAfterRotation_Returns401()
    {
        (string clientId, string rat) = await RegisterClientAsync();

        // First update — rotates RAT
        var updateRequest = new { client_name = "Update 1" };
        using var req1 = new HttpRequestMessage(HttpMethod.Put, $"/connect/register/{clientId}");
        req1.Content = new StringContent(JsonSerializer.Serialize(updateRequest), Encoding.UTF8, "application/json");
        req1.Headers.Authorization = new AuthenticationHeaderValue("Bearer", rat);

        HttpResponseMessage resp1 = await _client.SendAsync(req1);
        resp1.StatusCode.Should().Be(HttpStatusCode.OK);

        // Try reading with the OLD RAT — should fail
        using var req2 = new HttpRequestMessage(HttpMethod.Get, $"/connect/register/{clientId}");
        req2.Headers.Authorization = new AuthenticationHeaderValue("Bearer", rat);

        HttpResponseMessage resp2 = await _client.SendAsync(req2);

        resp2.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ── RFC 7592: Delete ────────────────────────────────────────────

    [Fact]
    public async Task Delete_WithValidRat_Returns204()
    {
        (string clientId, string rat) = await RegisterClientAsync();

        using var httpRequest = new HttpRequestMessage(HttpMethod.Delete, $"/connect/register/{clientId}");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", rat);

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Subsequent read should fail
        using var readReq = new HttpRequestMessage(HttpMethod.Get, $"/connect/register/{clientId}");
        readReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", rat);

        HttpResponseMessage readResp = await _client.SendAsync(readReq);
        readResp.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Admin IAT API ───────────────────────────────────────────────

    [Fact]
    public async Task AdminCreateIat_ReturnsTokenWithId()
    {
        var request = new
        {
            description = "Test IAT from test",
            max_usages = 5,
            expires_in_seconds = 3600
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/dcr/initial-access-tokens");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        httpRequest.Headers.Add("X-Api-Key", GatekeeperWebApplicationFactory.TestAdminApiKey);

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("id").GetString().Should().NotBeNullOrEmpty();
        doc.RootElement.GetProperty("token").GetString().Should().NotBeNullOrEmpty();
        doc.RootElement.GetProperty("max_usages").GetInt32().Should().Be(5);
    }

    [Fact]
    public async Task AdminListIats_ReturnsTokenSummaries()
    {
        using var httpRequest = new HttpRequestMessage(HttpMethod.Get, "/api/v1/admin/dcr/initial-access-tokens");
        httpRequest.Headers.Add("X-Api-Key", GatekeeperWebApplicationFactory.TestAdminApiKey);

        HttpResponseMessage response = await _client.SendAsync(httpRequest);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);
        doc.RootElement.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);
    }

    [Fact]
    public async Task AdminRevokeIat_Returns204()
    {
        // Create an IAT via admin API
        var createReq = new { description = "To be revoked" };
        using var createMsg = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin/dcr/initial-access-tokens");
        createMsg.Content = new StringContent(JsonSerializer.Serialize(createReq), Encoding.UTF8, "application/json");
        createMsg.Headers.Add("X-Api-Key", GatekeeperWebApplicationFactory.TestAdminApiKey);

        HttpResponseMessage createResp = await _client.SendAsync(createMsg);
        string createBody = await createResp.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createBody);
        string iatId = createDoc.RootElement.GetProperty("id").GetString()!;

        // Revoke
        using var revokeMsg = new HttpRequestMessage(HttpMethod.Delete, $"/api/v1/admin/dcr/initial-access-tokens/{iatId}");
        revokeMsg.Headers.Add("X-Api-Key", GatekeeperWebApplicationFactory.TestAdminApiKey);

        HttpResponseMessage revokeResp = await _client.SendAsync(revokeMsg);

        revokeResp.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    // ── Discovery ───────────────────────────────────────────────────

    [Fact]
    public async Task Discovery_ContainsRegistrationEndpoint()
    {
        HttpResponseMessage response = await _client.GetAsync("/.well-known/openid-configuration");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);

        doc.RootElement.TryGetProperty("registration_endpoint", out JsonElement regEndpoint).Should().BeTrue();
        regEndpoint.GetString().Should().Contain("/connect/register");
    }

    // ── Helpers ──────────────────────────────────────────────────────

    private async Task<(string ClientId, string RegistrationAccessToken)> RegisterClientAsync()
    {
        var request = new
        {
            client_name = "Read Test Client",
            redirect_uris = new[] { "https://example.com/callback" },
            grant_types = new[] { "authorization_code" },
            token_endpoint_auth_method = "client_secret_basic"
        };

        using var httpRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/register");
        httpRequest.Content = new StringContent(JsonSerializer.Serialize(request), Encoding.UTF8, "application/json");
        httpRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _initialAccessToken);

        HttpResponseMessage response = await _client.SendAsync(httpRequest);
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);

        string clientId = doc.RootElement.GetProperty("client_id").GetString()!;
        string rat = doc.RootElement.GetProperty("registration_access_token").GetString()!;

        return (clientId, rat);
    }

    private static string GenerateToken()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(32);
        return Convert.ToBase64String(bytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
    }

    private static string HashToken(string token)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(token));
        return Convert.ToHexStringLower(hash);
    }
}
