using System.Net;
using System.Net.Http.Headers;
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
/// Integration tests for OAuth 2.0 token, revocation, and introspection endpoints.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class TokenEndpointTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _client = null!;
    private string _testClientId = null!;
    private string _testClientSecret = null!;

    public TokenEndpointTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    public async Task InitializeAsync()
    {
        _client = _factory.CreateClient();
        _client.DefaultRequestHeaders.Add("X-CSRF-Token", "test-csrf");

        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
        IPasswordHasher passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        IKeyManager keyManager = scope.ServiceProvider.GetRequiredService<IKeyManager>();

        // Ensure a signing key exists (auto-creates if none)
        await keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.ES256, CancellationToken.None);

        // Create a test client with a known secret
        _testClientId = $"test-client-{Guid.NewGuid():N}";
        _testClientSecret = "test-secret-12345";

        var client = new Client
        {
            Id = Guid.NewGuid(),
            TenantId = Guid.Empty,
            ClientId = _testClientId,
            ClientName = "Token Test Client",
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
            Description = "Test secret",
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
        });

        db.Clients.Add(client);
        await db.SaveChangesAsync();
    }

    public Task DisposeAsync() => Task.CompletedTask;

    // ── Token Endpoint ──────────────────────────────────────────────

    [Fact]
    public async Task ClientCredentials_ReturnsAccessToken()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        response.Headers.CacheControl?.NoStore.Should().BeTrue();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("token_type").GetString().Should().Be("Bearer");
        root.GetProperty("expires_in").GetInt32().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task ClientCredentials_InvalidCredentials_Returns401()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, "wrong-secret");

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ClientCredentials_MissingGrantType_Returns400()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>());

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── Introspection ───────────────────────────────────────────────

    [Fact]
    public async Task Introspect_ActiveToken_ReturnsActive()
    {
        // First, get a token
        string accessToken = await GetAccessTokenAsync();

        // Introspect it
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = accessToken
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/introspect") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("active").GetBoolean().Should().BeTrue();
        doc.RootElement.GetProperty("token_type").GetString().Should().Be("Bearer");
    }

    // ── Revocation ──────────────────────────────────────────────────

    [Fact]
    public async Task Revoke_ValidToken_Returns200()
    {
        string accessToken = await GetAccessTokenAsync();

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = accessToken
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/revoke") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(request);

        // RFC 7009: always 200 OK
        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Introspect_RevokedToken_ReturnsInactive()
    {
        string accessToken = await GetAccessTokenAsync();

        // Revoke it
        var revokeContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = accessToken
        });

        using var revokeRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/revoke") { Content = revokeContent };
        revokeRequest.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);
        await _client.SendAsync(revokeRequest);

        // Introspect the revoked token
        var introspectContent = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = accessToken
        });

        using var introspectRequest = new HttpRequestMessage(HttpMethod.Post, "/connect/introspect") { Content = introspectContent };
        introspectRequest.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(introspectRequest);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("active").GetBoolean().Should().BeFalse();
    }

    // ── Helpers ─────────────────────────────────────────────────────

    private async Task<string> GetAccessTokenAsync()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(request);
        response.EnsureSuccessStatusCode();

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return doc.RootElement.GetProperty("access_token").GetString()!;
    }

    private static AuthenticationHeaderValue BasicAuth(string clientId, string secret)
    {
        string encoded = Convert.ToBase64String(
            Encoding.UTF8.GetBytes($"{clientId}:{secret}"));
        return new AuthenticationHeaderValue("Basic", encoded);
    }
}
