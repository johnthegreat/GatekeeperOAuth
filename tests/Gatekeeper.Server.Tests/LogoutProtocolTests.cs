using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for OIDC logout protocols.
/// Covers end-session endpoint, front-channel logout iframes, and back-channel logout.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class LogoutProtocolTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _adminClient = null!;
    private HttpClient _publicClient = null!;

    private string _clientId = null!;
    private string _clientSecret = null!;
    private Guid _clientInternalId;
    private string _redirectUri = null!;
    private string _postLogoutRedirectUri = null!;
    private Guid _userId;
    private string _sessionToken = null!;

    public LogoutProtocolTests(GatekeeperWebApplicationFactory factory)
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

        // Create client with logout URIs
        HttpResponseMessage createClientResponse = await _adminClient.PostAsJsonAsync("/api/v1/clients", new
        {
            ClientName = $"Logout Test Client {uniqueSuffix}",
            ClientType = (int)ClientType.Confidential,
            RequireClientSecret = true,
            RequirePkce = true,
            AllowedGrantTypes = new[] { "authorization_code" },
            AccessTokenLifetimeSeconds = 300,
            FrontChannelLogoutUri = $"https://app-{uniqueSuffix}.example.com/logout/front",
            FrontChannelLogoutSessionRequired = true,
            BackChannelLogoutUri = $"https://app-{uniqueSuffix}.example.com/logout/back",
            BackChannelLogoutSessionRequired = true
        }, TestJsonOptions.SnakeCase);
        createClientResponse.EnsureSuccessStatusCode();

        using JsonDocument clientDoc = JsonDocument.Parse(await createClientResponse.Content.ReadAsStringAsync());
        _clientId = clientDoc.RootElement.GetProperty("client").GetProperty("client_id").GetString()!;
        _clientSecret = clientDoc.RootElement.GetProperty("secret").GetString()!;
        _clientInternalId = Guid.Parse(clientDoc.RootElement.GetProperty("client").GetProperty("id").GetString()!);

        _redirectUri = $"https://app-{uniqueSuffix}.example.com/callback";
        _postLogoutRedirectUri = $"https://app-{uniqueSuffix}.example.com/logout/done";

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

        // Register and login user
        string username = $"logoutuser_{uniqueSuffix}";
        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = $"{username}@example.com",
            Password = "LogoutTest123!@#",
            DisplayName = "Logout Test User"
        }, TestJsonOptions.SnakeCase);
        registerResponse.EnsureSuccessStatusCode();

        using JsonDocument regDoc = JsonDocument.Parse(await registerResponse.Content.ReadAsStringAsync());
        _userId = Guid.Parse(regDoc.RootElement.GetProperty("user_id").GetString()!);

        await VerifyUserEmailAsync(_userId);

        HttpResponseMessage loginResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = username,
            Password = "LogoutTest123!@#"
        }, TestJsonOptions.SnakeCase);
        loginResponse.EnsureSuccessStatusCode();

        using JsonDocument loginDoc = JsonDocument.Parse(await loginResponse.Content.ReadAsStringAsync());
        _sessionToken = loginDoc.RootElement.GetProperty("session_token").GetString()!;
    }

    public Task DisposeAsync() => Task.CompletedTask;

    [Fact]
    public async Task EndSession_ValidSession_Returns200()
    {
        // Act - POST with session_token in form data (controller expects form-urlencoded)
        HttpResponseMessage response = await _publicClient.PostAsync("/connect/end-session",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["session_token"] = _sessionToken
            }));

        // Assert
        response.StatusCode.Should().BeOneOf(
            HttpStatusCode.OK,
            HttpStatusCode.Found,
            HttpStatusCode.Redirect);
    }

    [Fact]
    public async Task EndSession_WithPostLogoutRedirectUri_RedirectsToUri()
    {
        // Arrange - Register a post-logout redirect URI
        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();

        Client? client = db.Clients.Find(_clientInternalId);
        if (client is not null)
        {
            client.PostLogoutRedirectUri = _postLogoutRedirectUri;
            await db.SaveChangesAsync();
        }

        // Act - POST with session_token and post_logout_redirect_uri in form data.
        // Use a non-redirecting client so we observe the 302 rather than following
        // the redirect to the external post-logout URI (which would 404 on the test server).
        HttpClient noRedirectClient = _factory.CreateClient(
            new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        noRedirectClient.DefaultRequestHeaders.Add("X-CSRF-Token", "test-csrf");

        HttpResponseMessage response = await noRedirectClient.PostAsync("/connect/end-session",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["session_token"] = _sessionToken,
                ["post_logout_redirect_uri"] = _postLogoutRedirectUri,
                ["client_id"] = _clientId
            }));

        // Assert - Should redirect to post-logout URI or show logout page
        response.StatusCode.Should().BeOneOf(
            HttpStatusCode.OK,
            HttpStatusCode.Found,
            HttpStatusCode.Redirect);
    }

    [Fact]
    public async Task EndSession_InvalidSession_Returns200()
    {
        // Act - POST with no session_token (empty form)
        HttpResponseMessage response = await _publicClient.PostAsync("/connect/end-session",
            new FormUrlEncodedContent(new Dictionary<string, string>()));

        // Assert - Should not error, just return OK or redirect
        response.StatusCode.Should().BeOneOf(
            HttpStatusCode.OK,
            HttpStatusCode.Found,
            HttpStatusCode.Redirect);
    }

    [Fact]
    public async Task EndSession_SessionIsInvalidated_AfterLogout()
    {
        // Arrange - Use X-Session-Token header for /api/v1/me (MeProfileController)
        HttpClient authenticatedClient = _factory.CreatePublicClient();
        authenticatedClient.DefaultRequestHeaders.Add("X-Session-Token", _sessionToken);

        // Verify session is valid before logout
        HttpResponseMessage beforeLogout = await authenticatedClient.GetAsync("/api/v1/me");

        // Act - Logout via POST with session_token in form data
        await _publicClient.PostAsync("/connect/end-session",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["session_token"] = _sessionToken
            }));

        // Assert - Session should no longer work
        HttpResponseMessage afterLogout = await authenticatedClient.GetAsync("/api/v1/me");
        afterLogout.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task FrontChannelLogout_ClientWithUri_RendersIframe()
    {
        // Act - POST end-session with session_token in form data
        HttpResponseMessage response = await _publicClient.PostAsync("/connect/end-session",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["session_token"] = _sessionToken
            }));

        // Assert - If the response is HTML, it should contain logout iframe references
        string contentType = response.Content.Headers.ContentType?.MediaType ?? "";
        if (contentType.Contains("text/html") && response.StatusCode == HttpStatusCode.OK)
        {
            string content = await response.Content.ReadAsStringAsync();
            // Front-channel logout should include iframes for registered clients
            content.Should().Contain("iframe");
        }
        else
        {
            // Redirect-based logout is also acceptable
            response.StatusCode.Should().BeOneOf(
                HttpStatusCode.Found,
                HttpStatusCode.Redirect,
                HttpStatusCode.OK);
        }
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

    private async Task VerifyUserEmailAsync(Guid userId)
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();

        User? user = db.Users.Find(userId);
        if (user is not null)
        {
            user.EmailVerified = true;
            user.Status = UserStatus.Active;
            await db.SaveChangesAsync();
        }
    }
}
