using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the Admin API endpoints.
/// Validates CRUD operations and API key authentication.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class AdminApiTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _unauthClient;

    public AdminApiTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _unauthClient = factory.CreateClient();
    }

    // ── Authentication ──────────────────────────────────────────────

    [Fact]
    public async Task AdminApi_MissingApiKey_Returns401()
    {
        HttpResponseMessage response = await _unauthClient.GetAsync("/api/v1/clients");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task AdminApi_InvalidApiKey_Returns403()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/clients");
        request.Headers.Add("X-Api-Key", "wrong-key");

        HttpResponseMessage response = await _unauthClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    // ── Clients CRUD ────────────────────────────────────────────────

    [Fact]
    public async Task CreateClient_Returns201WithSecret()
    {
        var request = new
        {
            ClientName = "Test Client",
            ClientType = 0, // Confidential
            RequireClientSecret = true,
            AllowedGrantTypes = new[] { "client_credentials" }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/clients", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("client").GetProperty("client_id").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("secret").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task ListClients_ReturnsArray()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/clients");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.ValueKind.Should().Be(JsonValueKind.Array);
    }

    [Fact]
    public async Task ClientCrud_FullLifecycle()
    {
        // Create
        var createRequest = new
        {
            ClientName = "Lifecycle Test",
            ClientType = 0,
            RequireClientSecret = true,
            AllowedGrantTypes = new[] { "client_credentials" }
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/clients", createRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument createDoc = JsonDocument.Parse(
            await createResponse.Content.ReadAsStringAsync());
        string clientId = createDoc.RootElement
            .GetProperty("client").GetProperty("id").GetString()!;

        // Get by ID
        HttpResponseMessage getResponse = await _adminClient.GetAsync($"/api/v1/clients/{clientId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Update
        var updateRequest = new { ClientName = "Updated Name" };
        HttpResponseMessage updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/clients/{clientId}", updateRequest, TestJsonOptions.SnakeCase);
        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument updateDoc = JsonDocument.Parse(
            await updateResponse.Content.ReadAsStringAsync());
        updateDoc.RootElement.GetProperty("client_name").GetString().Should().Be("Updated Name");

        // Delete
        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/clients/{clientId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify deleted
        HttpResponseMessage getAfterDelete = await _adminClient.GetAsync(
            $"/api/v1/clients/{clientId}");
        getAfterDelete.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Scopes CRUD ─────────────────────────────────────────────────

    [Fact]
    public async Task ScopeCrud_CreateAndList()
    {
        var createRequest = new
        {
            Name = "test_scope",
            DisplayName = "Test Scope",
            Description = "A test scope",
            IsStandard = false
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/scopes", createRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        HttpResponseMessage listResponse = await _adminClient.GetAsync("/api/v1/scopes");
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument listDoc = JsonDocument.Parse(
            await listResponse.Content.ReadAsStringAsync());
        listDoc.RootElement.GetArrayLength().Should().BeGreaterThan(0);
    }

    // ── Identity Providers CRUD ─────────────────────────────────────

    [Fact]
    public async Task IdentityProviderCrud_CreateAndList()
    {
        var createRequest = new
        {
            Name = "test_idp",
            DisplayName = "Test IdP",
            ProviderType = 0, // Oidc
            IsAutoLinkEnabled = false,
            Configuration = "{\"authority\":\"https://example.com\"}"
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/identity-providers", createRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        HttpResponseMessage listResponse = await _adminClient.GetAsync(
            "/api/v1/identity-providers");
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);
    }
}
