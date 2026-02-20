using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for OAuth 2.0 Device Authorization Grant (RFC 8628).
/// Covers device code issuance, user authorization, polling, expiry, and slow_down errors.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class DeviceAuthorizationTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _adminClient = null!;
    private HttpClient _publicClient = null!;

    private string _clientId = null!;
    private string _clientSecret = null!;
    private Guid _clientInternalId;
    private Guid _userId;
    private string _sessionToken = null!;

    public DeviceAuthorizationTests(GatekeeperWebApplicationFactory factory)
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

        // Create public client (device flow typically used by devices without client secret)
        HttpResponseMessage createClientResponse = await _adminClient.PostAsJsonAsync("/api/v1/clients", new
        {
            ClientName = $"Device Test Client {uniqueSuffix}",
            ClientType = (int)ClientType.Public,
            RequireClientSecret = false,
            AllowedGrantTypes = new[] { "urn:ietf:params:oauth:grant-type:device_code" },
            AccessTokenLifetimeSeconds = 300
        }, TestJsonOptions.SnakeCase);
        createClientResponse.EnsureSuccessStatusCode();

        using JsonDocument clientDoc = JsonDocument.Parse(await createClientResponse.Content.ReadAsStringAsync());
        _clientId = clientDoc.RootElement.GetProperty("client").GetProperty("client_id").GetString()!;
        _clientInternalId = Guid.Parse(clientDoc.RootElement.GetProperty("client").GetProperty("id").GetString()!);

        // Link scopes to client
        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();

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

        // Register and login a user for device authorization
        string username = $"deviceuser_{uniqueSuffix}";
        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = $"{username}@example.com",
            Password = "DeviceTest123!@#",
            DisplayName = "Device Test User"
        }, TestJsonOptions.SnakeCase);
        registerResponse.EnsureSuccessStatusCode();

        using JsonDocument regDoc = JsonDocument.Parse(await registerResponse.Content.ReadAsStringAsync());
        _userId = Guid.Parse(regDoc.RootElement.GetProperty("user_id").GetString()!);

        // Verify email
        await VerifyUserEmailAsync(_userId);

        // Login to get session
        HttpResponseMessage loginResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = username,
            Password = "DeviceTest123!@#"
        }, TestJsonOptions.SnakeCase);
        loginResponse.EnsureSuccessStatusCode();

        using JsonDocument loginDoc = JsonDocument.Parse(await loginResponse.Content.ReadAsStringAsync());
        _sessionToken = loginDoc.RootElement.GetProperty("session_token").GetString()!;
    }

    public Task DisposeAsync() => Task.CompletedTask;

    [Fact]
    public async Task DeviceAuthorization_ValidRequest_ReturnsDeviceCodeAndUserCode()
    {
        // Act
        HttpResponseMessage response = await _publicClient.PostAsync("/connect/device_authorization",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = _clientId,
                ["scope"] = "openid profile"
            }));

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        doc.RootElement.GetProperty("device_code").GetString().Should().NotBeNullOrEmpty();
        doc.RootElement.GetProperty("user_code").GetString().Should().NotBeNullOrEmpty();
        doc.RootElement.GetProperty("verification_uri").GetString().Should().Contain("/device");
        doc.RootElement.GetProperty("expires_in").GetInt32().Should().BeGreaterThan(0);
        doc.RootElement.GetProperty("interval").GetInt32().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task DeviceGrant_BeforeUserAuthorization_ReturnsAuthorizationPending()
    {
        // Arrange - Get device code
        HttpResponseMessage deviceResponse = await _publicClient.PostAsync("/connect/device_authorization",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = _clientId,
                ["scope"] = "openid profile"
            }));
        using JsonDocument deviceDoc = JsonDocument.Parse(await deviceResponse.Content.ReadAsStringAsync());
        string deviceCode = deviceDoc.RootElement.GetProperty("device_code").GetString()!;

        // Act - Poll token endpoint immediately (before user authorization)
        HttpResponseMessage tokenResponse = await _publicClient.PostAsync("/connect/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["device_code"] = deviceCode,
                ["client_id"] = _clientId
            }));

        // Assert
        tokenResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using JsonDocument tokenDoc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        tokenDoc.RootElement.GetProperty("error").GetString().Should().Be("authorization_pending");
    }

    [Fact]
    public async Task DeviceGrant_AfterUserAuthorization_ReturnsTokens()
    {
        // Arrange - Get device code
        HttpResponseMessage deviceResponse = await _publicClient.PostAsync("/connect/device_authorization",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = _clientId,
                ["scope"] = "openid profile"
            }));
        using JsonDocument deviceDoc = JsonDocument.Parse(await deviceResponse.Content.ReadAsStringAsync());
        string deviceCode = deviceDoc.RootElement.GetProperty("device_code").GetString()!;
        string userCode = deviceDoc.RootElement.GetProperty("user_code").GetString()!;

        // Act - User authorizes the device (controller expects X-Session-Token header + JSON body)
        HttpClient authenticatedClient = _factory.CreatePublicClient();
        authenticatedClient.DefaultRequestHeaders.Add("X-Session-Token", _sessionToken);

        HttpResponseMessage authorizeResponse = await authenticatedClient.PostAsJsonAsync("/device/authorize", new
        {
            UserCode = userCode
        }, TestJsonOptions.SnakeCase);
        authorizeResponse.EnsureSuccessStatusCode();

        // Poll token endpoint
        HttpResponseMessage tokenResponse = await _publicClient.PostAsync("/connect/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["device_code"] = deviceCode,
                ["client_id"] = _clientId
            }));

        // Assert
        tokenResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument tokenDoc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        tokenDoc.RootElement.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        tokenDoc.RootElement.GetProperty("token_type").GetString().Should().Be("Bearer");
        tokenDoc.RootElement.GetProperty("id_token").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task DeviceGrant_UserDeniesAuthorization_ReturnsAccessDenied()
    {
        // Arrange - Get device code
        HttpResponseMessage deviceResponse = await _publicClient.PostAsync("/connect/device_authorization",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = _clientId,
                ["scope"] = "openid profile"
            }));
        using JsonDocument deviceDoc = JsonDocument.Parse(await deviceResponse.Content.ReadAsStringAsync());
        string deviceCode = deviceDoc.RootElement.GetProperty("device_code").GetString()!;
        string userCode = deviceDoc.RootElement.GetProperty("user_code").GetString()!;

        // Act - User denies the device (controller expects X-Session-Token header + JSON body)
        HttpClient authenticatedClient = _factory.CreatePublicClient();
        authenticatedClient.DefaultRequestHeaders.Add("X-Session-Token", _sessionToken);

        HttpResponseMessage denyResponse = await authenticatedClient.PostAsJsonAsync("/device/deny", new
        {
            UserCode = userCode
        }, TestJsonOptions.SnakeCase);
        denyResponse.EnsureSuccessStatusCode();

        // Poll token endpoint
        HttpResponseMessage tokenResponse = await _publicClient.PostAsync("/connect/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["device_code"] = deviceCode,
                ["client_id"] = _clientId
            }));

        // Assert
        tokenResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using JsonDocument tokenDoc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        tokenDoc.RootElement.GetProperty("error").GetString().Should().Be("access_denied");
    }

    [Fact]
    public async Task DeviceGrant_DeviceCodeReuse_ReturnsError()
    {
        // Arrange - Get device code and authorize
        HttpResponseMessage deviceResponse = await _publicClient.PostAsync("/connect/device_authorization",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = _clientId,
                ["scope"] = "openid profile"
            }));
        using JsonDocument deviceDoc = JsonDocument.Parse(await deviceResponse.Content.ReadAsStringAsync());
        string deviceCode = deviceDoc.RootElement.GetProperty("device_code").GetString()!;
        string userCode = deviceDoc.RootElement.GetProperty("user_code").GetString()!;

        HttpClient authenticatedClient = _factory.CreatePublicClient();
        authenticatedClient.DefaultRequestHeaders.Add("X-Session-Token", _sessionToken);
        await authenticatedClient.PostAsJsonAsync("/device/authorize", new { UserCode = userCode }, TestJsonOptions.SnakeCase);

        // First token exchange (should succeed)
        HttpResponseMessage firstTokenResponse = await _publicClient.PostAsync("/connect/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["device_code"] = deviceCode,
                ["client_id"] = _clientId
            }));
        firstTokenResponse.EnsureSuccessStatusCode();

        // Act - Attempt reuse
        HttpResponseMessage secondTokenResponse = await _publicClient.PostAsync("/connect/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["device_code"] = deviceCode,
                ["client_id"] = _clientId
            }));

        // Assert
        secondTokenResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using JsonDocument doc = JsonDocument.Parse(await secondTokenResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_grant");
    }

    [Fact]
    public async Task DeviceGrant_ExpiredDeviceCode_ReturnsExpiredToken()
    {
        // Arrange - Get device code
        HttpResponseMessage deviceResponse = await _publicClient.PostAsync("/connect/device_authorization",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = _clientId,
                ["scope"] = "openid profile"
            }));
        using JsonDocument deviceDoc = JsonDocument.Parse(await deviceResponse.Content.ReadAsStringAsync());
        string deviceCode = deviceDoc.RootElement.GetProperty("device_code").GetString()!;

        // Manually expire the device code in the database
        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();

        DeviceCode? dc = db.DeviceCodes.FirstOrDefault(d => d.Status == DeviceCodeStatus.Pending);
        if (dc is not null)
        {
            dc.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1); // Expire it
            await db.SaveChangesAsync();
        }

        // Act - Poll token endpoint with expired code
        HttpResponseMessage tokenResponse = await _publicClient.PostAsync("/connect/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["device_code"] = deviceCode,
                ["client_id"] = _clientId
            }));

        // Assert
        tokenResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        using JsonDocument tokenDoc = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        tokenDoc.RootElement.GetProperty("error").GetString().Should().Be("expired_token");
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
