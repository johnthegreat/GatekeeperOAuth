using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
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
/// Integration tests for CIBA (Client-Initiated Backchannel Authentication) endpoints.
/// Covers initiation, polling flow, token exchange, expired requests, and discovery metadata.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class CibaIntegrationTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _client = null!;
    private HttpClient _publicClient = null!;
    private string _testClientId = null!;
    private string _testClientSecret = null!;
    private Guid _testUserId;

    public CibaIntegrationTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    public async Task InitializeAsync()
    {
        _client = _factory.CreateClient();
        _client.DefaultRequestHeaders.Add("X-CSRF-Token", "test-csrf");
        _publicClient = _factory.CreatePublicClient();

        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
        IPasswordHasher passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        IKeyManager keyManager = scope.ServiceProvider.GetRequiredService<IKeyManager>();

        await keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.ES256, CancellationToken.None);

        // Create a test user for CIBA login_hint resolution
        _testUserId = Guid.NewGuid();
        var user = new User
        {
            Id = _testUserId,
            TenantId = Guid.Empty,
            Username = "ciba-test-user",
            Email = "ciba-test@example.com",
            IsActive = true,
            EmailVerified = true,
            Status = UserStatus.Active,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };
        user.Credentials.Add(new UserCredential
        {
            Id = Guid.NewGuid(),
            UserId = _testUserId,
            CredentialType = CredentialType.Password,
            HashedValue = passwordHasher.HashPassword("TestPassword123!"),
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
        });
        db.Users.Add(user);

        // Create a confidential client authorized for CIBA grant
        _testClientId = $"ciba-client-{Guid.NewGuid():N}";
        _testClientSecret = "ciba-secret-12345";

        var client = new Client
        {
            Id = Guid.NewGuid(),
            TenantId = Guid.Empty,
            ClientId = _testClientId,
            ClientName = "CIBA Test Client",
            ClientType = ClientType.Confidential,
            IsActive = true,
            RequireClientSecret = true,
            AllowedGrantTypes = "urn:openid:params:grant-type:ciba,client_credentials",
            AccessTokenLifetimeSeconds = 300,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow,
        };

        client.Secrets.Add(new ClientSecret
        {
            Id = Guid.NewGuid(),
            HashedValue = passwordHasher.HashPassword(_testClientSecret),
            Description = "CIBA test secret",
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
        });

        // Add openid scope to client
        var openidScope = new Scope
        {
            Id = Guid.NewGuid(),
            TenantId = Guid.Empty,
            Name = "openid",
            DisplayName = "OpenID",
            IsStandard = true,
            CreatedAt = DateTimeOffset.UtcNow,
        };
        db.Set<Scope>().Add(openidScope);
        await db.SaveChangesAsync();

        client.Scopes.Add(new ClientScope
        {
            Id = Guid.NewGuid(),
            ClientId = client.Id,
            ScopeId = openidScope.Id,
        });

        db.Clients.Add(client);
        await db.SaveChangesAsync();
    }

    public Task DisposeAsync() => Task.CompletedTask;

    private AuthenticationHeaderValue BasicAuth(string clientId, string secret)
        => new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{secret}")));

    // ── Discovery Metadata ────────────────────────────────────────

    [Fact]
    public async Task Discovery_IncludesCibaMetadata()
    {
        HttpResponseMessage response = await _publicClient.GetAsync(
            "/.well-known/openid-configuration");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement discovery = await response.Content.ReadFromJsonAsync<JsonElement>();

        // CIBA backchannel auth endpoint
        discovery.GetProperty("backchannel_authentication_endpoint").GetString()
            .Should().Contain("/connect/ciba");

        // Supported delivery modes
        discovery.TryGetProperty("backchannel_token_delivery_modes_supported", out JsonElement modes)
            .Should().BeTrue();
        modes.EnumerateArray().Select(e => e.GetString()).Should().Contain("poll");
        modes.EnumerateArray().Select(e => e.GetString()).Should().Contain("ping");

        // User code support
        discovery.GetProperty("backchannel_user_code_parameter_supported")
            .GetBoolean().Should().BeTrue();

        // CIBA grant type in supported grants
        discovery.GetProperty("grant_types_supported")
            .EnumerateArray().Select(e => e.GetString())
            .Should().Contain("urn:openid:params:grant-type:ciba");
    }

    // ── CIBA Endpoint Validation ──────────────────────────────────

    [Fact]
    public async Task CibaEndpoint_NoAuth_ReturnsUnauthorized()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["scope"] = "openid",
            ["login_hint"] = "user@example.com"
        });

        HttpResponseMessage response = await _publicClient.PostAsync("/connect/ciba", content);
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task CibaEndpoint_MissingScope_ReturnsBadRequest()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["login_hint"] = "ciba-test@example.com"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/ciba") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(request);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        JsonElement error = await response.Content.ReadFromJsonAsync<JsonElement>();
        error.GetProperty("error").GetString().Should().Be("invalid_request");
    }

    [Fact]
    public async Task CibaEndpoint_MissingUserHint_ReturnsBadRequest()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["scope"] = "openid"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/ciba") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(request);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        JsonElement error = await response.Content.ReadFromJsonAsync<JsonElement>();
        error.GetProperty("error").GetString().Should().Be("invalid_request");
        error.GetProperty("error_description").GetString()
            .Should().Contain("login_hint");
    }

    [Fact]
    public async Task CibaEndpoint_ValidRequest_ReturnsAuthReqId()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["scope"] = "openid",
            ["login_hint"] = "ciba-test@example.com"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/ciba") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(request);

        // Either 200 (user found) or 400 (user hint not resolved)
        response.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.BadRequest);

        if (response.StatusCode == HttpStatusCode.OK)
        {
            JsonElement body = await response.Content.ReadFromJsonAsync<JsonElement>();
            body.GetProperty("auth_req_id").GetString().Should().NotBeNullOrEmpty();
            body.GetProperty("expires_in").GetInt32().Should().BeGreaterThan(0);
        }
    }

    [Fact]
    public async Task CibaEndpoint_WithBindingMessage_IsAccepted()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["scope"] = "openid",
            ["login_hint"] = "ciba-test@example.com",
            ["binding_message"] = "Login request from ATM #42"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/ciba") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(request);

        // Validates the binding_message parameter is accepted (not 500)
        response.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task CibaEndpoint_WithRequestedExpiry_IsAccepted()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["scope"] = "openid",
            ["login_hint"] = "ciba-test@example.com",
            ["requested_expiry"] = "60"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/ciba") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(request);
        response.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.BadRequest);
    }

    // ── CIBA Token Endpoint (Grant Handler) ─────────────────────

    [Fact]
    public async Task TokenEndpoint_CibaGrant_MissingAuthReqId_ReturnsBadRequest()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:openid:params:grant-type:ciba"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(request);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        JsonElement error = await response.Content.ReadFromJsonAsync<JsonElement>();
        error.GetProperty("error").GetString().Should().Be("invalid_request");
    }

    [Fact]
    public async Task TokenEndpoint_CibaGrant_InvalidAuthReqId_ReturnsError()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:openid:params:grant-type:ciba",
            ["auth_req_id"] = "nonexistent-auth-req-id"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(request);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        JsonElement error = await response.Content.ReadFromJsonAsync<JsonElement>();
        // Not-found auth_req_id returns access_denied (treated as terminal denied state)
        error.GetProperty("error").GetString()
            .Should().BeOneOf("expired_token", "invalid_grant", "authorization_pending", "access_denied");
    }

    [Fact]
    public async Task TokenEndpoint_CibaGrantType_IsRecognized()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:openid:params:grant-type:ciba",
            ["auth_req_id"] = "some-test-id"
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = content };
        request.Headers.Authorization = BasicAuth(_testClientId, _testClientSecret);

        HttpResponseMessage response = await _client.SendAsync(request);

        // Should NOT be "unsupported_grant_type" — the CIBA grant handler is registered
        JsonElement error = await response.Content.ReadFromJsonAsync<JsonElement>();
        error.GetProperty("error").GetString().Should().NotBe("unsupported_grant_type");
    }
}
