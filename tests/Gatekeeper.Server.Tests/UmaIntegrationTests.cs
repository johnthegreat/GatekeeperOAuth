using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for UMA 2.0: resource registration, permission tickets,
/// RPT grant flow, policy evaluation, claims gathering, owner self-service, and discovery.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class UmaIntegrationTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _adminClient = null!;
    private HttpClient _publicClient = null!;

    private string _testClientId = null!;
    private Guid _testClientDbId;
    private Guid _testUserId;

    public UmaIntegrationTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    public async Task InitializeAsync()
    {
        _adminClient = _factory.CreateAdminClient();
        _publicClient = _factory.CreateClient();
        _publicClient.DefaultRequestHeaders.Add("X-CSRF-Token", "test-csrf");

        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();

        _testClientId = $"uma-client-{Guid.NewGuid():N}";
        _testClientDbId = Guid.NewGuid();
        _testUserId = Guid.NewGuid();

        var client = new Client
        {
            Id = _testClientDbId,
            TenantId = Guid.Empty,
            ClientId = _testClientId,
            ClientName = "UMA Test Client",
            ClientType = ClientType.Public,
            IsActive = true,
            RequireClientSecret = false,
            AllowedGrantTypes = "urn:ietf:params:oauth:grant-type:uma-ticket",
            AccessTokenLifetimeSeconds = 300,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow,
        };
        db.Clients.Add(client);

        var user = new User
        {
            Id = _testUserId,
            TenantId = Guid.Empty,
            Username = $"uma-user-{Guid.NewGuid():N}@test.local",
            Email = $"uma-user-{Guid.NewGuid():N}@test.local",
            EmailVerified = true,
            IsActive = true,
            Status = UserStatus.Active,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow,
        };
        db.Users.Add(user);

        await db.SaveChangesAsync();
    }

    public Task DisposeAsync() => Task.CompletedTask;

    // ── Resource Registration CRUD ──────────────────────────────

    [Fact]
    public async Task CreateResource_Returns201WithId()
    {
        var request = new
        {
            ResourceServerId = _testClientDbId,
            OwnerId = _testUserId,
            Name = "Photo Album",
            Type = "http://example.com/photo",
            IconUri = "https://example.com/icon.png",
            Description = "User's photo album",
            Scopes = "read,write"
        };

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync("/uma/resource_set", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("id").GetString().Should().NotBeNullOrEmpty();
        doc.RootElement.GetProperty("name").GetString().Should().Be("Photo Album");
        doc.RootElement.GetProperty("scopes").GetString().Should().Be("read,write");
    }

    [Fact]
    public async Task GetResource_ReturnsResource()
    {
        Guid resourceId = await CreateResourceAsync();

        HttpResponseMessage response = await _publicClient.GetAsync($"/uma/resource_set/{resourceId}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("id").GetString().Should().Be(resourceId.ToString());
    }

    [Fact]
    public async Task ListResources_ReturnsIdArray()
    {
        Guid rsId = Guid.NewGuid();
        Guid r1 = await CreateResourceAsync(rsId);
        Guid r2 = await CreateResourceAsync(rsId);

        HttpResponseMessage response = await _publicClient.GetAsync($"/uma/resource_set?resourceServerId={rsId}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        List<string> ids = doc.RootElement.EnumerateArray().Select(e => e.GetString()!).ToList();
        ids.Should().Contain(r1.ToString()).And.Contain(r2.ToString());
    }

    [Fact]
    public async Task UpdateResource_ReturnsUpdated()
    {
        Guid resourceId = await CreateResourceAsync();

        var updateReq = new
        {
            ResourceServerId = _testClientDbId,
            OwnerId = _testUserId,
            Name = "Updated Album",
            Type = "http://example.com/photo",
            Scopes = "read,write,delete"
        };

        HttpResponseMessage response = await _publicClient.PutAsJsonAsync($"/uma/resource_set/{resourceId}", updateReq, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("name").GetString().Should().Be("Updated Album");
        doc.RootElement.GetProperty("scopes").GetString().Should().Be("read,write,delete");
    }

    [Fact]
    public async Task DeleteResource_Returns204()
    {
        Guid resourceId = await CreateResourceAsync();

        HttpResponseMessage response = await _publicClient.DeleteAsync($"/uma/resource_set/{resourceId}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task GetNonExistentResource_Returns404()
    {
        HttpResponseMessage response = await _publicClient.GetAsync($"/uma/resource_set/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Permission Tickets ──────────────────────────────────────

    [Fact]
    public async Task CreatePermissionTicket_ReturnsTicket()
    {
        Guid resourceId = await CreateResourceAsync();

        var permReq = new[] { new { ResourceId = resourceId, ClientId = _testClientDbId, Scopes = "read" } };

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync("/uma/permission", permReq, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("ticket").GetString().Should().NotBeNullOrEmpty();
    }

    // ── Admin Policy CRUD ───────────────────────────────────────

    [Fact]
    public async Task CreatePolicy_Returns201()
    {
        Guid resourceId = await CreateResourceAsync();

        var policyReq = new
        {
            ResourceId = resourceId,
            Name = "Allow All",
            Scopes = "read,write",
            ClaimantConditionsJson = (string?)null
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/admin/uma/policies", policyReq, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("id").GetString().Should().NotBeNullOrEmpty();
        doc.RootElement.GetProperty("name").GetString().Should().Be("Allow All");
    }

    [Fact]
    public async Task GetPolicy_ReturnsPolicy()
    {
        Guid resourceId = await CreateResourceAsync();
        Guid policyId = await CreatePolicyAsync(resourceId, "Test Policy", "read");

        HttpResponseMessage response = await _adminClient.GetAsync($"/api/v1/admin/uma/policies/{policyId}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("name").GetString().Should().Be("Test Policy");
    }

    [Fact]
    public async Task ListPoliciesByResource_ReturnsList()
    {
        Guid resourceId = await CreateResourceAsync();
        await CreatePolicyAsync(resourceId, "Policy A", "read");
        await CreatePolicyAsync(resourceId, "Policy B", "write");

        HttpResponseMessage response = await _adminClient.GetAsync($"/api/v1/admin/uma/policies?resourceId={resourceId}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetArrayLength().Should().BeGreaterThanOrEqualTo(2);
    }

    [Fact]
    public async Task UpdatePolicy_ReturnsUpdated()
    {
        Guid resourceId = await CreateResourceAsync();
        Guid policyId = await CreatePolicyAsync(resourceId, "Original", "read");

        var updateReq = new
        {
            ResourceId = resourceId,
            Name = "Updated",
            Scopes = "read,write",
            ClaimantConditionsJson = (string?)null
        };

        HttpResponseMessage response = await _adminClient.PutAsJsonAsync($"/api/v1/admin/uma/policies/{policyId}", updateReq, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("name").GetString().Should().Be("Updated");
    }

    [Fact]
    public async Task DeletePolicy_Returns204()
    {
        Guid resourceId = await CreateResourceAsync();
        Guid policyId = await CreatePolicyAsync(resourceId, "ToDelete", "read");

        HttpResponseMessage response = await _adminClient.DeleteAsync($"/api/v1/admin/uma/policies/{policyId}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    // ── RPT Grant Flow ──────────────────────────────────────────

    [Fact]
    public async Task ExchangeTicket_WithMatchingPolicy_ReturnsRpt()
    {
        Guid resourceId = await CreateResourceAsync();
        await CreatePolicyAsync(resourceId, "Open Policy", "read");
        string ticket = await CreateTicketAsync(resourceId, "read");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:uma-ticket",
            ["ticket"] = ticket,
            ["client_id"] = _testClientId,
        });

        HttpResponseMessage response = await _publicClient.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        doc.RootElement.GetProperty("token_type").GetString().Should().Be("Bearer");
        doc.RootElement.GetProperty("expires_in").GetInt32().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task ExchangeTicket_WithNoPolicy_ReturnsDenied()
    {
        Guid resourceId = await CreateResourceAsync();
        string ticket = await CreateTicketAsync(resourceId, "read");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:uma-ticket",
            ["ticket"] = ticket,
            ["client_id"] = _testClientId,
        });

        HttpResponseMessage response = await _publicClient.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("error").GetString().Should().Be("request_denied");
    }

    [Fact]
    public async Task ExchangeTicket_InvalidTicket_ReturnsError()
    {
        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:uma-ticket",
            ["ticket"] = "invalid-ticket-string",
            ["client_id"] = _testClientId,
        });

        HttpResponseMessage response = await _publicClient.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("error").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task ExchangeTicket_MatchingClaimantSub_ReturnsRpt()
    {
        Guid resourceId = await CreateResourceAsync();
        string conditions = JsonSerializer.Serialize(new Dictionary<string, string> { ["sub"] = "user123" });
        await CreatePolicyAsync(resourceId, "Sub Policy", "read", conditions);
        string ticket = await CreateTicketAsync(resourceId, "read");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:uma-ticket",
            ["ticket"] = ticket,
            ["client_id"] = _testClientId,
            ["claim_token_sub"] = "user123",
        });

        HttpResponseMessage response = await _publicClient.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task ExchangeTicket_NonMatchingClaimantSub_ReturnsDenied()
    {
        Guid resourceId = await CreateResourceAsync();
        string conditions = JsonSerializer.Serialize(new Dictionary<string, string> { ["sub"] = "user123" });
        await CreatePolicyAsync(resourceId, "Sub Policy", "read", conditions);
        string ticket = await CreateTicketAsync(resourceId, "read");

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:uma-ticket",
            ["ticket"] = ticket,
            ["client_id"] = _testClientId,
            ["claim_token_sub"] = "wrong-user",
        });

        HttpResponseMessage response = await _publicClient.PostAsync("/connect/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("error").GetString().Should().Be("request_denied");
    }

    // ── Claims Gathering ────────────────────────────────────────

    [Fact]
    public async Task GetRequiredClaims_UnknownTicket_ReturnsEmpty()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/uma/claims?ticket=unknown-ticket");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("required_claims").GetArrayLength().Should().Be(0);
    }

    [Fact]
    public async Task SubmitClaims_NoSession_ReturnsError()
    {
        var submission = new
        {
            Ticket = "nonexistent-ticket",
            Claims = new Dictionary<string, string> { ["email"] = "user@example.com" }
        };

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync("/uma/claims", submission, TestJsonOptions.SnakeCase);

        // CompleteClaimsGatheringAsync throws for missing session → 500
        response.StatusCode.Should().Be(HttpStatusCode.InternalServerError);
    }

    // ── Owner Self-Service ──────────────────────────────────────

    [Fact]
    public async Task ListOwnResources_ReturnsResources()
    {
        await CreateResourceAsync(ownerId: _testUserId);

        HttpClient meClient = _factory.CreateAdminClient();
        meClient.DefaultRequestHeaders.Add("X-User-Id", _testUserId.ToString());

        HttpResponseMessage response = await meClient.GetAsync("/api/v1/me/uma/resources");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);
    }

    [Fact]
    public async Task CreateSharingPolicy_Returns201()
    {
        Guid resourceId = await CreateResourceAsync(ownerId: _testUserId);

        HttpClient meClient = _factory.CreateAdminClient();
        meClient.DefaultRequestHeaders.Add("X-User-Id", _testUserId.ToString());

        var policyReq = new
        {
            Name = "Share with org",
            Scopes = "read",
            ClaimantConditionsJson = (string?)null
        };

        HttpResponseMessage response = await meClient.PostAsJsonAsync(
            $"/api/v1/me/uma/resources/{resourceId}/policies", policyReq, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);
    }

    // ── Discovery ───────────────────────────────────────────────

    [Fact]
    public async Task Discovery_IncludesUmaEndpoints()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/.well-known/openid-configuration");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("uma2_resource_registration_endpoint").GetString()
            .Should().EndWith("/uma/resource_set");
        doc.RootElement.GetProperty("uma2_permission_endpoint").GetString()
            .Should().EndWith("/uma/permission");
        doc.RootElement.GetProperty("uma_claims_interaction_endpoint").GetString()
            .Should().EndWith("/uma/claims");
    }

    [Fact]
    public async Task Discovery_IncludesUmaGrantType()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/.well-known/openid-configuration");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("grant_types_supported").EnumerateArray()
            .Select(e => e.GetString())
            .Should().Contain("urn:ietf:params:oauth:grant-type:uma-ticket");
    }

    // ── Helpers ──────────────────────────────────────────────────

    private async Task<Guid> CreateResourceAsync(Guid? rsId = null, Guid? ownerId = null)
    {
        var request = new
        {
            ResourceServerId = rsId ?? _testClientDbId,
            OwnerId = ownerId ?? _testUserId,
            Name = $"Resource-{Guid.NewGuid():N}",
            Type = "http://example.com/photo",
            IconUri = "https://example.com/icon.png",
            Description = "Test resource",
            Scopes = "read,write"
        };

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync("/uma/resource_set", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return Guid.Parse(doc.RootElement.GetProperty("id").GetString()!);
    }

    private async Task<Guid> CreatePolicyAsync(Guid resourceId, string name, string scopes, string? conditions = null)
    {
        var policyReq = new
        {
            ResourceId = resourceId,
            Name = name,
            Scopes = scopes,
            ClaimantConditionsJson = conditions
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/admin/uma/policies", policyReq, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return Guid.Parse(doc.RootElement.GetProperty("id").GetString()!);
    }

    private async Task<string> CreateTicketAsync(Guid resourceId, string scopes)
    {
        var permReq = new[] { new { ResourceId = resourceId, ClientId = _testClientDbId, Scopes = scopes } };

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync("/uma/permission", permReq, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("ticket").GetString()!;
    }
}
