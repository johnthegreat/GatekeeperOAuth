using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for mTLS admin endpoints: trust store CRUD, certificate pins,
/// mTLS configuration, and discovery document updates for RFC 8705.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class MtlsIntegrationTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;

    public MtlsIntegrationTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
    }

    // ── Trust Store CRUD ─────────────────────────────────────────

    [Fact]
    public async Task ListTrustStore_Empty_ReturnsOk()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/certificates/trust-store");
        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task TrustStore_FullCrudLifecycle_Succeeds()
    {
        // Create
        var createRequest = new
        {
            certificate_pem = "-----BEGIN CERTIFICATE-----\nMIIBkDCB+gIJAL...\n-----END CERTIFICATE-----",
            subject_dn = "CN=Test CA, O=Gatekeeper Tests",
            issuer_dn = "CN=Test Root CA",
            thumbprint = "abc123def456",
            is_active = true,
            expires_at = DateTimeOffset.UtcNow.AddYears(5)
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/certificates/trust-store", createRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string certId = created.GetProperty("id").GetString()!;
        created.GetProperty("subject_dn").GetString().Should().Be("CN=Test CA, O=Gatekeeper Tests");

        // Read
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/certificates/trust-store/{certId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement fetched = await getResponse.Content.ReadFromJsonAsync<JsonElement>();
        fetched.GetProperty("thumbprint").GetString().Should().Be("abc123def456");

        // Update
        var updateRequest = new
        {
            subject_dn = "CN=Updated CA, O=Gatekeeper Tests",
            is_active = false
        };

        HttpResponseMessage updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/certificates/trust-store/{certId}", updateRequest, TestJsonOptions.SnakeCase);
        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement updated = await updateResponse.Content.ReadFromJsonAsync<JsonElement>();
        updated.GetProperty("subject_dn").GetString().Should().Be("CN=Updated CA, O=Gatekeeper Tests");
        updated.GetProperty("is_active").GetBoolean().Should().BeFalse();

        // Delete
        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/certificates/trust-store/{certId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify deleted
        HttpResponseMessage afterDelete = await _adminClient.GetAsync(
            $"/api/v1/admin/certificates/trust-store/{certId}");
        afterDelete.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task CreateTrustedCert_MissingPem_ReturnsBadRequest()
    {
        var request = new
        {
            subject_dn = "CN=No PEM"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/certificates/trust-store", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── Trust Store Not Found Cases ──────────────────────────────

    [Fact]
    public async Task GetTrustedCert_NonExistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/certificates/trust-store/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task UpdateTrustedCert_NonExistent_ReturnsNotFound()
    {
        var request = new { subject_dn = "CN=Ghost" };
        HttpResponseMessage response = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/certificates/trust-store/{Guid.NewGuid()}", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task DeleteTrustedCert_NonExistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/certificates/trust-store/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Certificate Pins CRUD ────────────────────────────────────

    [Fact]
    public async Task ListPins_Empty_ReturnsOk()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/certificates/pins");
        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Pins_CreateAndList_Succeeds()
    {
        var request = new
        {
            thumbprint = "sha256-test-pin-value-abc123",
            pin_type = "sha256",
            subject_dn = "CN=Pinned Client"
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/certificates/pins", request, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        created.GetProperty("thumbprint").GetString().Should().Be("sha256-test-pin-value-abc123");
        created.GetProperty("pin_type").GetString().Should().Be("sha256");
    }

    [Fact]
    public async Task CreatePin_MissingThumbprint_ReturnsBadRequest()
    {
        var request = new
        {
            pin_type = "sha256"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/certificates/pins", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task DeletePin_NonExistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/certificates/pins/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task GetPin_NonExistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/certificates/pins/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Pins_CreateAndDelete_Succeeds()
    {
        var request = new
        {
            thumbprint = "delete-test-pin-value",
            pin_type = "thumbprint"
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/certificates/pins", request, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string pinId = created.GetProperty("id").GetString()!;

        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/certificates/pins/{pinId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify deleted
        HttpResponseMessage afterDelete = await _adminClient.GetAsync(
            $"/api/v1/admin/certificates/pins/{pinId}");
        afterDelete.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── mTLS Configuration ───────────────────────────────────────

    [Fact]
    public async Task GetMtlsConfig_ReturnsCurrentSettings()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/certificates/config");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement config = await response.Content.ReadFromJsonAsync<JsonElement>();
        config.GetProperty("enforcement_mode").GetString().Should().NotBeNullOrEmpty();
        config.GetProperty("validate_chain").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task UpdateMtlsConfig_ChangesMode_ReturnsUpdated()
    {
        var request = new
        {
            enforcement_mode = "Optional",
            required_paths = new[] { "/connect/token", "/connect/revoke" },
            validate_chain = false
        };

        HttpResponseMessage response = await _adminClient.PutAsJsonAsync(
            "/api/v1/admin/certificates/config", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement updated = await response.Content.ReadFromJsonAsync<JsonElement>();
        updated.GetProperty("enforcement_mode").GetString().Should().Be("Optional");
        updated.GetProperty("validate_chain").GetBoolean().Should().BeFalse();
    }

    // ── Discovery Document ───────────────────────────────────────

    [Fact]
    public async Task Discovery_IncludesMtlsMetadata()
    {
        HttpClient publicClient = _factory.CreatePublicClient();
        HttpResponseMessage response = await publicClient.GetAsync(
            "/.well-known/openid-configuration");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement discovery = await response.Content.ReadFromJsonAsync<JsonElement>();

        // RFC 8705 metadata
        discovery.GetProperty("tls_client_certificate_bound_access_tokens")
            .GetBoolean().Should().BeTrue();

        discovery.TryGetProperty("mtls_endpoint_aliases", out JsonElement aliases)
            .Should().BeTrue();

        aliases.GetProperty("token_endpoint").GetString().Should().Contain("/connect/token");
        aliases.GetProperty("revocation_endpoint").GetString().Should().Contain("/connect/revoke");
        aliases.GetProperty("introspection_endpoint").GetString().Should().Contain("/connect/introspect");
    }
}
