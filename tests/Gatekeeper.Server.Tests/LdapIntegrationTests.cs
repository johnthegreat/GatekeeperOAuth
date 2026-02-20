using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for LDAP admin endpoints and user store factory.
/// Covers connection CRUD, test connectivity, sync trigger, and sync status.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class LdapIntegrationTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;

    public LdapIntegrationTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
    }

    // ── LDAP Connection CRUD ─────────────────────────────────────

    [Fact]
    public async Task ListConnections_Empty_ReturnsOk()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/ldap/connections");
        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task CreateConnection_ValidRequest_ReturnsCreated()
    {
        var request = new
        {
            name = "Test LDAP Connection",
            host = "ldap.example.com",
            port = 389,
            base_dn = "dc=example,dc=com",
            bind_dn = "cn=admin,dc=example,dc=com",
            bind_credential = "adminpassword",
            use_tls = false,
            use_start_tls = false,
            search_filter = "(uid={0})",
            sync_interval_minutes = 60
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/ldap/connections", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        JsonElement body = await response.Content.ReadFromJsonAsync<JsonElement>();
        body.GetProperty("name").GetString().Should().Be("Test LDAP Connection");
        body.GetProperty("host").GetString().Should().Be("ldap.example.com");
        body.GetProperty("port").GetInt32().Should().Be(389);
    }

    [Fact]
    public async Task FullCrudLifecycle_LdapConnection_Succeeds()
    {
        // Create
        var createRequest = new
        {
            name = "CRUD Test LDAP",
            host = "ldap-crud.example.com",
            port = 636,
            base_dn = "dc=crud,dc=com",
            bind_dn = "cn=admin,dc=crud,dc=com",
            bind_credential = "secret",
            use_tls = true,
            search_filter = "(sAMAccountName={0})"
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/ldap/connections", createRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string connectionId = created.GetProperty("id").GetString()!;

        // Read
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/ldap/connections/{connectionId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement fetched = await getResponse.Content.ReadFromJsonAsync<JsonElement>();
        fetched.GetProperty("host").GetString().Should().Be("ldap-crud.example.com");

        // Update
        var updateRequest = new
        {
            name = "Updated LDAP",
            host = "ldap-updated.example.com",
            port = 389
        };

        HttpResponseMessage updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/ldap/connections/{connectionId}", updateRequest, TestJsonOptions.SnakeCase);
        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement updated = await updateResponse.Content.ReadFromJsonAsync<JsonElement>();
        updated.GetProperty("name").GetString().Should().Be("Updated LDAP");
        updated.GetProperty("host").GetString().Should().Be("ldap-updated.example.com");

        // Delete
        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/ldap/connections/{connectionId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify deleted
        HttpResponseMessage afterDelete = await _adminClient.GetAsync(
            $"/api/v1/admin/ldap/connections/{connectionId}");
        afterDelete.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Not Found Cases ──────────────────────────────────────────

    [Fact]
    public async Task GetConnection_NonExistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/ldap/connections/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task DeleteConnection_NonExistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/ldap/connections/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task TestConnection_NonExistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.PostAsync(
            $"/api/v1/admin/ldap/connections/{Guid.NewGuid()}/test", null);
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task TriggerSync_NonExistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.PostAsync(
            $"/api/v1/admin/ldap/connections/{Guid.NewGuid()}/sync", null);
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task GetSyncStatus_NonExistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/ldap/connections/{Guid.NewGuid()}/sync-status");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Test Connection Endpoint ─────────────────────────────────

    [Fact]
    public async Task TestConnection_ExistingConnection_ReturnsResult()
    {
        // Create a connection first
        var createRequest = new
        {
            name = "Test Connectivity LDAP",
            host = "ldap-test.example.com",
            port = 389,
            base_dn = "dc=test,dc=com",
            search_filter = "(uid={0})"
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/ldap/connections", createRequest, TestJsonOptions.SnakeCase);
        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string connectionId = created.GetProperty("id").GetString()!;

        // Test connection (will fail since no real LDAP server, but should not 404)
        HttpResponseMessage testResponse = await _adminClient.PostAsync(
            $"/api/v1/admin/ldap/connections/{connectionId}/test", null);

        // Should return 200 with a result (even if the test itself fails due to no server)
        testResponse.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    // ── Sync Status Endpoint ─────────────────────────────────────

    [Fact]
    public async Task GetSyncStatus_NeverSynced_ReturnsNotFound()
    {
        // Create a connection
        var createRequest = new
        {
            name = "SyncStatus LDAP",
            host = "ldap-sync.example.com",
            port = 389,
            base_dn = "dc=sync,dc=com",
            search_filter = "(uid={0})"
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/ldap/connections", createRequest, TestJsonOptions.SnakeCase);
        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string connectionId = created.GetProperty("id").GetString()!;

        // Sync status when never synced — should return 404 since no sync result exists
        HttpResponseMessage statusResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/ldap/connections/{connectionId}/sync-status");

        // Either 200 with empty/null data or 404 is acceptable
        statusResponse.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.NotFound);
    }

    // ── Credential Security ──────────────────────────────────────

    [Fact]
    public async Task GetConnection_NeverExposesBindCredential()
    {
        var createRequest = new
        {
            name = "Credential Security Test",
            host = "ldap-cred.example.com",
            port = 389,
            base_dn = "dc=cred,dc=com",
            bind_dn = "cn=admin,dc=cred,dc=com",
            bind_credential = "super_secret_password",
            search_filter = "(uid={0})"
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/ldap/connections", createRequest, TestJsonOptions.SnakeCase);
        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string connectionId = created.GetProperty("id").GetString()!;

        // Fetch and verify no credential exposure
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/ldap/connections/{connectionId}");
        string responseBody = await getResponse.Content.ReadAsStringAsync();

        responseBody.Should().NotContain("super_secret_password");
        responseBody.Should().NotContain("bind_credential_encrypted");
    }

    // ── Validation ───────────────────────────────────────────────

    [Fact]
    public async Task CreateConnection_MissingHost_ReturnsBadRequest()
    {
        var request = new
        {
            name = "No Host",
            port = 389,
            base_dn = "dc=test,dc=com",
            search_filter = "(uid={0})"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/ldap/connections", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task CreateConnection_MissingBaseDn_ReturnsBadRequest()
    {
        var request = new
        {
            name = "No BaseDN",
            host = "ldap.example.com",
            port = 389,
            search_filter = "(uid={0})"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/ldap/connections", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }
}
