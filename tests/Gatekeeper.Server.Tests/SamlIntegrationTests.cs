using System.Net;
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
/// Integration tests for SAML 2.0 endpoints including SP endpoints (ACS, metadata, login),
/// IdP endpoints (SSO, metadata, SLO), and admin SAML/LDAP configuration APIs.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class SamlIntegrationTests : IClassFixture<GatekeeperWebApplicationFactory>
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _publicClient;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public SamlIntegrationTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _publicClient = factory.CreatePublicClient();
    }

    // ── SP Metadata Endpoint ─────────────────────────────────────────

    [Fact]
    public async Task GetSpMetadata_ReturnsXml()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/saml/metadata");

        // May return 400 if no SP config exists, but should not return 500
        response.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.BadRequest);
    }

    // ── SP ACS Endpoint ──────────────────────────────────────────────

    [Fact]
    public async Task Acs_WithoutSamlResponse_ReturnsBadRequest()
    {
        var content = new FormUrlEncodedContent([]);
        HttpResponseMessage response = await _publicClient.PostAsync("/saml/acs", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Acs_WithInvalidSamlResponse_ReturnsBadRequest()
    {
        string invalidBase64 = Convert.ToBase64String(
            Encoding.UTF8.GetBytes("<invalid>not a saml response</invalid>"));

        var content = new FormUrlEncodedContent(new[]
        {
            new KeyValuePair<string, string>("SAMLResponse", invalidBase64)
        });

        HttpResponseMessage response = await _publicClient.PostAsync("/saml/acs", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── SP Login Initiation ──────────────────────────────────────────

    [Fact]
    public async Task InitiateLogin_WithNonexistentProvider_ReturnsBadRequest()
    {
        Guid fakeId = Guid.NewGuid();
        HttpResponseMessage response = await _publicClient.GetAsync($"/saml/login/{fakeId}");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── IdP SSO Endpoint ─────────────────────────────────────────────

    [Fact]
    public async Task IdpSso_Post_WithoutSamlRequest_ReturnsBadRequest()
    {
        var content = new FormUrlEncodedContent([]);
        HttpResponseMessage response = await _publicClient.PostAsync("/saml/idp/sso", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task IdpSso_Get_WithoutSamlRequest_ReturnsBadRequest()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/saml/idp/sso");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task IdpSso_Post_WithSamlRequest_ReturnsOk()
    {
        string authnRequest = Convert.ToBase64String(
            Encoding.UTF8.GetBytes("<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_test\" Version=\"2.0\"/>"));

        var content = new FormUrlEncodedContent(new[]
        {
            new KeyValuePair<string, string>("SAMLRequest", authnRequest)
        });

        HttpResponseMessage response = await _publicClient.PostAsync("/saml/idp/sso", content);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    // ── IdP Metadata Endpoint ────────────────────────────────────────

    [Fact]
    public async Task GetIdpMetadata_ReturnsXml()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/saml/idp/metadata");

        response.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.BadRequest);
    }

    // ── IdP SLO Endpoint ─────────────────────────────────────────────

    [Fact]
    public async Task IdpSlo_WithoutSamlRequest_ReturnsBadRequest()
    {
        var content = new FormUrlEncodedContent([]);
        HttpResponseMessage response = await _publicClient.PostAsync("/saml/idp/slo", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── Admin SAML IdP Config CRUD ───────────────────────────────────

    [Fact]
    public async Task AdminSamlIdpConfig_FullCrudLifecycle()
    {
        // First create an identity provider
        Guid idpId = await CreateIdentityProviderAsync();

        // CREATE
        var createRequest = new
        {
            IdentityProviderId = idpId,
            EntityId = "https://external-idp.example.com/saml/metadata",
            SingleSignOnServiceUrl = "https://external-idp.example.com/saml/sso",
            SingleLogoutServiceUrl = "https://external-idp.example.com/saml/slo",
            SigningCertificatePem = "-----BEGIN CERTIFICATE-----\nMIIBxTCCAW...\n-----END CERTIFICATE-----",
            SamlBinding = (int)SamlBinding.HttpPost,
            WantAuthnRequestsSigned = false
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/saml/idp-configs", createRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string configId = created.GetProperty("id").GetString()!;
        created.GetProperty("entity_id").GetString().Should().Be(createRequest.EntityId);

        // READ
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/saml/idp-configs/{configId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // LIST
        HttpResponseMessage listResponse = await _adminClient.GetAsync(
            "/api/v1/admin/saml/idp-configs");
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // UPDATE
        var updateRequest = new
        {
            EntityId = "https://updated-idp.example.com/saml/metadata",
            IsActive = false
        };

        HttpResponseMessage updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/saml/idp-configs/{configId}", updateRequest, TestJsonOptions.SnakeCase);
        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement updated = await updateResponse.Content.ReadFromJsonAsync<JsonElement>();
        updated.GetProperty("entity_id").GetString().Should().Be(updateRequest.EntityId);
        updated.GetProperty("is_active").GetBoolean().Should().BeFalse();

        // DELETE
        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/saml/idp-configs/{configId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify deleted
        HttpResponseMessage getDeletedResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/saml/idp-configs/{configId}");
        getDeletedResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Admin SAML SP Config CRUD ────────────────────────────────────

    [Fact]
    public async Task AdminSamlSpConfig_FullCrudLifecycle()
    {
        // CREATE
        var createRequest = new
        {
            EntityId = "https://sp.example.com/saml/metadata",
            AssertionConsumerServiceUrl = "https://sp.example.com/saml/acs",
            SingleLogoutServiceUrl = "https://sp.example.com/saml/slo",
            WantAssertionsSigned = true,
            WantResponseSigned = true,
            NameIdFormat = (int)SamlNameIdFormat.EmailAddress
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/saml/sp-configs", createRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string configId = created.GetProperty("id").GetString()!;
        created.GetProperty("entity_id").GetString().Should().Be(createRequest.EntityId);

        // READ
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/saml/sp-configs/{configId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // LIST
        HttpResponseMessage listResponse = await _adminClient.GetAsync(
            "/api/v1/admin/saml/sp-configs");
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // UPDATE
        var updateRequest = new
        {
            EntityId = "https://updated-sp.example.com/saml/metadata",
            IsActive = false
        };

        HttpResponseMessage updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/saml/sp-configs/{configId}", updateRequest, TestJsonOptions.SnakeCase);
        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // DELETE
        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/saml/sp-configs/{configId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    // ── Admin SAML Metadata Import ───────────────────────────────────

    [Fact]
    public async Task ImportIdpMetadata_WithInvalidXml_ReturnsBadRequest()
    {
        var request = new { MetadataXml = "<not-valid-saml/>" };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/saml/idp-configs/import-metadata", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task ImportIdpMetadata_WithEmptyXml_ReturnsBadRequest()
    {
        var request = new { MetadataXml = "" };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/saml/idp-configs/import-metadata", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── Admin SAML Metadata Download ─────────────────────────────────

    [Fact]
    public async Task AdminSpMetadata_ReturnsXmlOrBadRequest()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/saml/sp-metadata");

        response.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task AdminIdpMetadata_ReturnsXmlOrBadRequest()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/saml/idp-metadata");

        response.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.BadRequest);
    }

    // ── Admin LDAP Connection CRUD ───────────────────────────────────

    [Fact]
    public async Task AdminLdapConnection_FullCrudLifecycle()
    {
        // CREATE
        var createRequest = new
        {
            Name = "Test LDAP Connection",
            Host = "ldap.example.com",
            Port = 389,
            BaseDn = "dc=example,dc=com",
            BindDn = "cn=admin,dc=example,dc=com",
            BindCredential = "admin-password",
            UseTls = false,
            UseStartTls = false,
            SearchFilter = "(uid={0})",
            SyncIntervalMinutes = 30
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/ldap/connections", createRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string connectionId = created.GetProperty("id").GetString()!;
        created.GetProperty("name").GetString().Should().Be(createRequest.Name);
        created.GetProperty("host").GetString().Should().Be(createRequest.Host);
        created.GetProperty("has_bind_credential").GetBoolean().Should().BeTrue();

        // READ
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/ldap/connections/{connectionId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // LIST
        HttpResponseMessage listResponse = await _adminClient.GetAsync(
            "/api/v1/admin/ldap/connections");
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // UPDATE
        var updateRequest = new
        {
            Name = "Updated LDAP Connection",
            Port = 636,
            UseTls = true,
            IsActive = false
        };

        HttpResponseMessage updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/ldap/connections/{connectionId}", updateRequest, TestJsonOptions.SnakeCase);
        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement updated = await updateResponse.Content.ReadFromJsonAsync<JsonElement>();
        updated.GetProperty("name").GetString().Should().Be(updateRequest.Name);
        updated.GetProperty("port").GetInt32().Should().Be(636);
        updated.GetProperty("use_tls").GetBoolean().Should().BeTrue();

        // DELETE
        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/ldap/connections/{connectionId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify deleted
        HttpResponseMessage getDeletedResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/ldap/connections/{connectionId}");
        getDeletedResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Admin LDAP Connection Not Found Cases ────────────────────────

    [Fact]
    public async Task AdminLdapConnection_GetNonexistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/ldap/connections/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task AdminLdapConnection_DeleteNonexistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/ldap/connections/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task AdminLdapConnection_TestNonexistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.PostAsync(
            $"/api/v1/admin/ldap/connections/{Guid.NewGuid()}/test", null);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task AdminLdapConnection_SyncNonexistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.PostAsync(
            $"/api/v1/admin/ldap/connections/{Guid.NewGuid()}/sync", null);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task AdminLdapConnection_SyncStatusNonexistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/ldap/connections/{Guid.NewGuid()}/sync-status");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Admin SAML IdP Config Not Found Cases ────────────────────────

    [Fact]
    public async Task AdminSamlIdpConfig_GetNonexistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/saml/idp-configs/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task AdminSamlIdpConfig_DeleteNonexistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/saml/idp-configs/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Admin SAML SP Config Not Found Cases ─────────────────────────

    [Fact]
    public async Task AdminSamlSpConfig_GetNonexistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/saml/sp-configs/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task AdminSamlSpConfig_DeleteNonexistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/saml/sp-configs/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── SP SLO Endpoint ──────────────────────────────────────────────

    [Fact]
    public async Task SpSlo_WithoutSamlResponse_ReturnsBadRequest()
    {
        var content = new FormUrlEncodedContent([]);
        HttpResponseMessage response = await _publicClient.PostAsync("/saml/slo/response", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── Helpers ──────────────────────────────────────────────────────

    private async Task<Guid> CreateIdentityProviderAsync()
    {
        var request = new
        {
            Name = $"test-saml-idp-{Guid.NewGuid():N}",
            DisplayName = "Test SAML IdP",
            ProviderType = (int)IdentityProviderType.Saml,
            IsAutoLinkEnabled = false,
            Configuration = "{}",
            ClaimMappings = (string?)null
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/identity-providers", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        JsonElement created = await response.Content.ReadFromJsonAsync<JsonElement>();
        return Guid.Parse(created.GetProperty("id").GetString()!);
    }
}
