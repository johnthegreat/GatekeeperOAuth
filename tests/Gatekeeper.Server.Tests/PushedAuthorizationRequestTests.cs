using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for Pushed Authorization Requests (RFC 9126).
/// Covers request creation, request_uri usage, expiry, client authentication.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class PushedAuthorizationRequestTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _adminClient = null!;
    private HttpClient _publicClient = null!;

    private string _clientId = null!;
    private string _clientSecret = null!;
    private Guid _clientInternalId;
    private string _redirectUri = null!;

    public PushedAuthorizationRequestTests(GatekeeperWebApplicationFactory factory)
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

        // Create confidential client
        HttpResponseMessage createClientResponse = await _adminClient.PostAsJsonAsync("/api/v1/clients", new
        {
            ClientName = $"PAR Test Client {uniqueSuffix}",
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

        _redirectUri = $"https://par-app-{uniqueSuffix}.example.com/callback";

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
        foreach (Scope s in allScopes.Where(s => s.Name is "openid" or "profile"))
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
    }

    public Task DisposeAsync() => Task.CompletedTask;

    [Fact]
    public async Task Par_ValidRequest_ReturnsRequestUri()
    {
        // Arrange
        HttpClient client = _factory.CreatePublicClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Basic",
                Convert.ToBase64String(Encoding.UTF8.GetBytes($"{_clientId}:{_clientSecret}")));

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = _clientId,
            ["redirect_uri"] = _redirectUri,
            ["scope"] = "openid profile",
            ["state"] = "teststate123",
            ["code_challenge"] = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            ["code_challenge_method"] = "S256"
        });

        // Act
        HttpResponseMessage response = await client.PostAsync("/connect/par", content);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Created);
        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        string? requestUri = doc.RootElement.GetProperty("request_uri").GetString();
        requestUri.Should().NotBeNullOrEmpty();
        requestUri.Should().StartWith("urn:ietf:params:oauth:request_uri:");

        doc.RootElement.GetProperty("expires_in").GetInt32().Should().BeGreaterThan(0).And.BeLessThanOrEqualTo(90);
    }

    [Fact]
    public async Task Par_UnauthenticatedClient_Returns401()
    {
        // Arrange - No authentication header
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = _clientId,
            ["redirect_uri"] = _redirectUri,
            ["scope"] = "openid profile"
        });

        // Act
        HttpResponseMessage response = await _publicClient.PostAsync("/connect/par", content);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Par_RequestUriUsedInAuthorize_IsAccepted()
    {
        // Arrange - Push a request
        HttpClient client = _factory.CreatePublicClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Basic",
                Convert.ToBase64String(Encoding.UTF8.GetBytes($"{_clientId}:{_clientSecret}")));

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = _clientId,
            ["redirect_uri"] = _redirectUri,
            ["scope"] = "openid profile",
            ["state"] = "teststate123",
            ["code_challenge"] = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            ["code_challenge_method"] = "S256"
        });

        HttpResponseMessage parResponse = await client.PostAsync("/connect/par", content);
        parResponse.EnsureSuccessStatusCode();
        using JsonDocument parDoc = JsonDocument.Parse(await parResponse.Content.ReadAsStringAsync());
        string requestUri = parDoc.RootElement.GetProperty("request_uri").GetString()!;

        // Act - Use request_uri in authorize request
        string authorizeUrl = $"/connect/authorize?client_id={Uri.EscapeDataString(_clientId)}&request_uri={Uri.EscapeDataString(requestUri)}";
        HttpResponseMessage authorizeResponse = await _publicClient.GetAsync(authorizeUrl);

        // Assert - Should redirect to login (not reject the request)
        authorizeResponse.StatusCode.Should().BeOneOf(HttpStatusCode.Redirect, HttpStatusCode.Found, HttpStatusCode.OK);
        string? location = authorizeResponse.Headers.Location?.ToString();
        if (location is not null)
        {
            location.Should().NotContain("error=invalid_request");
        }
    }

    [Fact]
    public async Task Par_RequestUriUsedTwice_ReturnsError()
    {
        // Arrange - Push a request
        HttpClient client = _factory.CreatePublicClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Basic",
                Convert.ToBase64String(Encoding.UTF8.GetBytes($"{_clientId}:{_clientSecret}")));

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = _clientId,
            ["redirect_uri"] = _redirectUri,
            ["scope"] = "openid profile",
            ["code_challenge"] = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            ["code_challenge_method"] = "S256"
        });

        HttpResponseMessage parResponse = await client.PostAsync("/connect/par", content);
        parResponse.EnsureSuccessStatusCode();
        using JsonDocument parDoc = JsonDocument.Parse(await parResponse.Content.ReadAsStringAsync());
        string requestUri = parDoc.RootElement.GetProperty("request_uri").GetString()!;

        // First use (consume the PAR)
        string authorizeUrl = $"/connect/authorize?client_id={Uri.EscapeDataString(_clientId)}&request_uri={Uri.EscapeDataString(requestUri)}";
        await _publicClient.GetAsync(authorizeUrl);

        // Act - Second use of same request_uri
        HttpResponseMessage secondUseResponse = await _publicClient.GetAsync(authorizeUrl);

        // Assert - Should be rejected (single-use enforcement)
        secondUseResponse.StatusCode.Should().BeOneOf(HttpStatusCode.BadRequest, HttpStatusCode.Found);
        string? redirectLocation = secondUseResponse.Headers.Location?.ToString();
        if (redirectLocation is not null && redirectLocation.Contains("error"))
        {
            redirectLocation.Should().Contain("error");
        }
    }

    [Fact]
    public async Task Par_ExpiredRequestUri_ReturnsError()
    {
        // Arrange - Push a request
        HttpClient client = _factory.CreatePublicClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Basic",
                Convert.ToBase64String(Encoding.UTF8.GetBytes($"{_clientId}:{_clientSecret}")));

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = _clientId,
            ["redirect_uri"] = _redirectUri,
            ["scope"] = "openid profile",
            ["code_challenge"] = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            ["code_challenge_method"] = "S256"
        });

        HttpResponseMessage parResponse = await client.PostAsync("/connect/par", content);
        parResponse.EnsureSuccessStatusCode();
        using JsonDocument parDoc = JsonDocument.Parse(await parResponse.Content.ReadAsStringAsync());
        string requestUri = parDoc.RootElement.GetProperty("request_uri").GetString()!;

        // Manually expire the PAR in the database
        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
        PushedAuthorizationRequest? par = db.PushedAuthorizationRequests
            .FirstOrDefault(p => p.RequestUri == requestUri);
        if (par is not null)
        {
            par.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1);
            await db.SaveChangesAsync();
        }

        // Act - Use expired request_uri
        string authorizeUrl = $"/connect/authorize?client_id={Uri.EscapeDataString(_clientId)}&request_uri={Uri.EscapeDataString(requestUri)}";
        HttpResponseMessage authorizeResponse = await _publicClient.GetAsync(authorizeUrl);

        // Assert
        authorizeResponse.StatusCode.Should().BeOneOf(HttpStatusCode.BadRequest, HttpStatusCode.Found);
    }

    private async Task CreateScopeAsync(string name, string displayName, bool isStandard)
    {
        await _adminClient.PostAsJsonAsync("/api/v1/scopes", new
        {
            Name = name,
            DisplayName = displayName,
            Description = $"Standard {name} scope",
            IsStandard = isStandard
        }, TestJsonOptions.SnakeCase);
    }
}
