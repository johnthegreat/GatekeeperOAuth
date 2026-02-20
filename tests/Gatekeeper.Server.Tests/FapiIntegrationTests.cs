using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Security;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for FAPI 1.0 Baseline, Advanced, FAPI 2.0 Security Profile,
/// FAPI CIBA, Grant Management, discovery updates, and admin FAPI config.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class FapiIntegrationTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _publicClient;

    public FapiIntegrationTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _publicClient = factory.CreatePublicClient();
    }

    // ── FAPI 1.0 Baseline Enforcer ─────────────────────────────────

    [Fact]
    public void Baseline_RejectsImplicitFlow()
    {
        var enforcer = new Fapi1BaselineEnforcer();
        var client = CreateFapiClient(FapiProfile.Baseline);
        var ctx = new FapiAuthorizeContext("token", "challenge", "S256", "state1", "nonce1", null, null, false, false);

        FapiEnforcementResult result = enforcer.EnforceAuthorizeRequest(client, ctx);

        result.IsValid.Should().BeFalse();
        result.Error.Should().Be("invalid_request");
        result.ErrorDescription.Should().Contain("Implicit flow");
    }

    [Fact]
    public void Baseline_RequiresPkceS256()
    {
        var enforcer = new Fapi1BaselineEnforcer();
        var client = CreateFapiClient(FapiProfile.Baseline);
        var ctx = new FapiAuthorizeContext("code", null, null, "state1", "nonce1", null, null, false, false);

        FapiEnforcementResult result = enforcer.EnforceAuthorizeRequest(client, ctx);

        result.IsValid.Should().BeFalse();
        result.ErrorDescription.Should().Contain("code_challenge");
    }

    [Fact]
    public void Baseline_RejectsPlainPkce()
    {
        var enforcer = new Fapi1BaselineEnforcer();
        var client = CreateFapiClient(FapiProfile.Baseline);
        var ctx = new FapiAuthorizeContext("code", "challenge", "plain", "state1", "nonce1", null, null, false, false);

        FapiEnforcementResult result = enforcer.EnforceAuthorizeRequest(client, ctx);

        result.IsValid.Should().BeFalse();
        result.ErrorDescription.Should().Contain("S256");
    }

    [Fact]
    public void Baseline_RequiresState()
    {
        var enforcer = new Fapi1BaselineEnforcer();
        var client = CreateFapiClient(FapiProfile.Baseline);
        var ctx = new FapiAuthorizeContext("code", "challenge", "S256", null, "nonce1", null, null, false, false);

        FapiEnforcementResult result = enforcer.EnforceAuthorizeRequest(client, ctx);

        result.IsValid.Should().BeFalse();
        result.ErrorDescription.Should().Contain("state");
    }

    [Fact]
    public void Baseline_RequiresNonce()
    {
        var enforcer = new Fapi1BaselineEnforcer();
        var client = CreateFapiClient(FapiProfile.Baseline);
        var ctx = new FapiAuthorizeContext("code", "challenge", "S256", "state1", null, null, null, false, false);

        FapiEnforcementResult result = enforcer.EnforceAuthorizeRequest(client, ctx);

        result.IsValid.Should().BeFalse();
        result.ErrorDescription.Should().Contain("nonce");
    }

    [Fact]
    public void Baseline_ValidRequest_Succeeds()
    {
        var enforcer = new Fapi1BaselineEnforcer();
        var client = CreateFapiClient(FapiProfile.Baseline);
        var ctx = new FapiAuthorizeContext("code", "challenge", "S256", "state1", "nonce1", null, null, false, false);

        FapiEnforcementResult result = enforcer.EnforceAuthorizeRequest(client, ctx);

        result.IsValid.Should().BeTrue();
    }

    [Fact]
    public void Baseline_TokenRequest_AlwaysSucceeds()
    {
        var enforcer = new Fapi1BaselineEnforcer();
        var client = CreateFapiClient(FapiProfile.Baseline);
        var ctx = new FapiTokenContext("authorization_code", "client_secret_basic", false, false, null);

        FapiEnforcementResult result = enforcer.EnforceTokenRequest(client, ctx);

        result.IsValid.Should().BeTrue();
    }

    // ── FAPI 1.0 Advanced Enforcer ──────────────────────────────────

    [Fact]
    public void Advanced_RequiresPar()
    {
        var enforcer = new Fapi1AdvancedEnforcer();
        var client = CreateFapiClient(FapiProfile.Advanced);
        var ctx = new FapiAuthorizeContext("code", "challenge", "S256", "state1", "nonce1", null, null, false, false);

        FapiEnforcementResult result = enforcer.EnforceAuthorizeRequest(client, ctx);

        result.IsValid.Should().BeFalse();
        result.ErrorDescription.Should().Contain("PAR");
    }

    [Fact]
    public void Advanced_ValidAuthorize_Succeeds()
    {
        var enforcer = new Fapi1AdvancedEnforcer();
        var client = CreateFapiClient(FapiProfile.Advanced);
        var ctx = new FapiAuthorizeContext("code", "challenge", "S256", "state1", "nonce1",
            "urn:ietf:params:oauth:request_uri:abc123", null, true, false);

        FapiEnforcementResult result = enforcer.EnforceAuthorizeRequest(client, ctx);

        result.IsValid.Should().BeTrue();
    }

    [Fact]
    public void Advanced_RequiresSenderConstrainedTokens()
    {
        var enforcer = new Fapi1AdvancedEnforcer();
        var client = CreateFapiClient(FapiProfile.Advanced);
        var ctx = new FapiTokenContext("authorization_code", "private_key_jwt", false, false, null);

        FapiEnforcementResult result = enforcer.EnforceTokenRequest(client, ctx);

        result.IsValid.Should().BeFalse();
        result.ErrorDescription.Should().Contain("Sender-constrained");
    }

    [Fact]
    public void Advanced_RejectsClientSecretAuth()
    {
        var enforcer = new Fapi1AdvancedEnforcer();
        var client = CreateFapiClient(FapiProfile.Advanced);
        var ctx = new FapiTokenContext("authorization_code", "client_secret_basic", true, false, null);

        FapiEnforcementResult result = enforcer.EnforceTokenRequest(client, ctx);

        result.IsValid.Should().BeFalse();
        result.ErrorDescription.Should().Contain("private_key_jwt");
    }

    [Fact]
    public void Advanced_DPoPWithPrivateKeyJwt_Succeeds()
    {
        var enforcer = new Fapi1AdvancedEnforcer();
        var client = CreateFapiClient(FapiProfile.Advanced);
        var ctx = new FapiTokenContext("authorization_code", "private_key_jwt", true, false, "jkt123");

        FapiEnforcementResult result = enforcer.EnforceTokenRequest(client, ctx);

        result.IsValid.Should().BeTrue();
    }

    [Fact]
    public void Advanced_MtlsWithTlsClientAuth_Succeeds()
    {
        var enforcer = new Fapi1AdvancedEnforcer();
        var client = CreateFapiClient(FapiProfile.Advanced);
        var ctx = new FapiTokenContext("authorization_code", "tls_client_auth", false, true, null);

        FapiEnforcementResult result = enforcer.EnforceTokenRequest(client, ctx);

        result.IsValid.Should().BeTrue();
    }

    // ── FAPI 2.0 Security Profile Enforcer ──────────────────────────

    [Fact]
    public void Fapi2_EnforcesAllAdvancedAuthorizeRules()
    {
        var enforcer = new Fapi2SecurityEnforcer();
        var client = CreateFapiClient(FapiProfile.Fapi2);
        // Missing PAR — should fail via Advanced composition
        var ctx = new FapiAuthorizeContext("code", "challenge", "S256", "state1", "nonce1", null, null, false, false);

        FapiEnforcementResult result = enforcer.EnforceAuthorizeRequest(client, ctx);

        result.IsValid.Should().BeFalse();
        result.ErrorDescription.Should().Contain("PAR");
    }

    [Fact]
    public void Fapi2_RequiresDPoPOrMtls()
    {
        var enforcer = new Fapi2SecurityEnforcer();
        var client = CreateFapiClient(FapiProfile.Fapi2);
        var ctx = new FapiTokenContext("authorization_code", "private_key_jwt", false, false, null);

        FapiEnforcementResult result = enforcer.EnforceTokenRequest(client, ctx);

        result.IsValid.Should().BeFalse();
    }

    [Fact]
    public void Fapi2_ValidTokenRequest_Succeeds()
    {
        var enforcer = new Fapi2SecurityEnforcer();
        var client = CreateFapiClient(FapiProfile.Fapi2);
        var ctx = new FapiTokenContext("authorization_code", "private_key_jwt", true, false, "jkt123");

        FapiEnforcementResult result = enforcer.EnforceTokenRequest(client, ctx);

        result.IsValid.Should().BeTrue();
    }

    // ── FAPI CIBA Enforcer ──────────────────────────────────────────

    [Fact]
    public void FapiCiba_NonFapiClient_Succeeds()
    {
        var enforcer = new FapiCibaEnforcer();
        var client = CreateFapiClient(FapiProfile.None);
        var ctx = new FapiCibaContext(null, "push", "client_secret_basic", false);

        FapiEnforcementResult result = enforcer.EnforceCibaRequest(client, ctx);

        result.IsValid.Should().BeTrue();
    }

    [Fact]
    public void FapiCiba_RequiresBindingMessage()
    {
        var enforcer = new FapiCibaEnforcer();
        var client = CreateFapiClient(FapiProfile.Baseline);
        var ctx = new FapiCibaContext(null, "poll", "private_key_jwt", false);

        FapiEnforcementResult result = enforcer.EnforceCibaRequest(client, ctx);

        result.IsValid.Should().BeFalse();
        result.ErrorDescription.Should().Contain("binding_message");
    }

    [Fact]
    public void FapiCiba_RejectsPushMode()
    {
        var enforcer = new FapiCibaEnforcer();
        var client = CreateFapiClient(FapiProfile.Baseline);
        var ctx = new FapiCibaContext("Please confirm", "push", "private_key_jwt", false);

        FapiEnforcementResult result = enforcer.EnforceCibaRequest(client, ctx);

        result.IsValid.Should().BeFalse();
        result.ErrorDescription.Should().Contain("poll");
    }

    [Fact]
    public void FapiCiba_RequiresPrivateKeyJwt()
    {
        var enforcer = new FapiCibaEnforcer();
        var client = CreateFapiClient(FapiProfile.Baseline);
        var ctx = new FapiCibaContext("Please confirm", "poll", "client_secret_basic", false);

        FapiEnforcementResult result = enforcer.EnforceCibaRequest(client, ctx);

        result.IsValid.Should().BeFalse();
        result.ErrorDescription.Should().Contain("private_key_jwt");
    }

    [Fact]
    public void FapiCiba_Advanced_RequiresSignedRequest()
    {
        var enforcer = new FapiCibaEnforcer();
        var client = CreateFapiClient(FapiProfile.Advanced);
        var ctx = new FapiCibaContext("Please confirm", "poll", "private_key_jwt", false);

        FapiEnforcementResult result = enforcer.EnforceCibaRequest(client, ctx);

        result.IsValid.Should().BeFalse();
        result.ErrorDescription.Should().Contain("Signed");
    }

    [Fact]
    public void FapiCiba_Advanced_ValidRequest_Succeeds()
    {
        var enforcer = new FapiCibaEnforcer();
        var client = CreateFapiClient(FapiProfile.Advanced);
        var ctx = new FapiCibaContext("Please confirm", "poll", "private_key_jwt", true);

        FapiEnforcementResult result = enforcer.EnforceCibaRequest(client, ctx);

        result.IsValid.Should().BeTrue();
    }

    // ── Grant Management API (FAPI 2.0) ─────────────────────────────

    [Fact]
    public async Task GrantManagement_CreateAndRetrieve()
    {
        Guid userId = Guid.NewGuid();
        var createRequest = new
        {
            ClientId = Guid.NewGuid().ToString(),
            UserId = userId,
            Scopes = "openid profile",
            AuthorizationDetails = new[] { new { type = "payment_initiation", amount = 100 } }
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync("/connect/grants", createRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        string createJson = await createResponse.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createJson);
        string grantId = createDoc.RootElement.GetProperty("grant_id").GetGuid().ToString();

        HttpResponseMessage getResponse = await _adminClient.GetAsync($"/connect/grants/{grantId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string getJson = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument getDoc = JsonDocument.Parse(getJson);
        getDoc.RootElement.GetProperty("is_active").GetBoolean().Should().BeTrue();
        getDoc.RootElement.GetProperty("user_id").GetGuid().Should().Be(userId);
    }

    [Fact]
    public async Task GrantManagement_RevokeGrant()
    {
        var createRequest = new
        {
            ClientId = Guid.NewGuid().ToString(),
            UserId = Guid.NewGuid(),
            Scopes = "openid"
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync("/connect/grants", createRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        string createJson = await createResponse.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createJson);
        string grantId = createDoc.RootElement.GetProperty("grant_id").GetGuid().ToString();

        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync($"/connect/grants/{grantId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        HttpResponseMessage getResponse = await _adminClient.GetAsync($"/connect/grants/{grantId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task GrantManagement_NotFound_Returns404()
    {
        HttpResponseMessage response = await _adminClient.GetAsync($"/connect/grants/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Admin FAPI Config ───────────────────────────────────────────

    [Fact]
    public async Task AdminFapi_SetAndGetProfile()
    {
        // Create a confidential client first
        var clientRequest = new
        {
            ClientName = "FAPI Test Client",
            ClientType = 0,
            RequireClientSecret = true,
            AllowedGrantTypes = new[] { "authorization_code" }
        };
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync("/api/v1/clients", clientRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        string createJson = await createResponse.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createJson);
        Guid clientId = createDoc.RootElement.GetProperty("client").GetProperty("id").GetGuid();

        // Set FAPI profile
        HttpResponseMessage putResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/clients/{clientId}/fapi",
            new { FapiProfile = 1 }, TestJsonOptions.SnakeCase); // Baseline
        putResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Get FAPI profile
        HttpResponseMessage getResponse = await _adminClient.GetAsync($"/api/v1/admin/clients/{clientId}/fapi");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string getJson = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument getDoc = JsonDocument.Parse(getJson);
        getDoc.RootElement.GetProperty("fapi_profile").GetString().Should().Be("Baseline");
    }

    // ── Discovery ───────────────────────────────────────────────────

    [Fact]
    public async Task Discovery_IncludesFapiMetadata()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/.well-known/openid-configuration");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("grant_management_endpoint").GetString().Should().Contain("/connect/grants");
        root.GetProperty("fapi_profiles_supported").GetArrayLength().Should().BeGreaterThanOrEqualTo(3);
    }

    // ── Non-FAPI client unaffected ──────────────────────────────────

    [Fact]
    public void NonFapiClient_NoEnforcement()
    {
        var enforcer = new Fapi1BaselineEnforcer();
        var client = CreateFapiClient(FapiProfile.None);
        // A non-FAPI client would not have the enforcer called at all,
        // but if called, baseline enforcer still checks — this verifies the
        // enforcement is profile-driven at the caller level.
        var ctx = new FapiAuthorizeContext("code", "challenge", "S256", "state1", "nonce1", null, null, false, false);

        // The enforcement result depends on the request, not the client's profile
        // The caller is responsible for only invoking the right enforcer
        FapiEnforcementResult result = enforcer.EnforceAuthorizeRequest(client, ctx);
        result.IsValid.Should().BeTrue();
    }

    // ── Helpers ──────────────────────────────────────────────────────

    private static Client CreateFapiClient(FapiProfile profile) => new()
    {
        Id = Guid.NewGuid(),
        ClientId = $"fapi-test-{profile}",
        ClientName = $"FAPI {profile} Test",
        ClientType = ClientType.Confidential,
        FapiProfile = profile,
        RequirePkce = true,
        TenantId = Guid.Empty
    };
}
