using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for Phase 8 Stream 8: Platform Integrations.
/// Covers Cloud IAM token exchange, HRIS integration, and Service Mesh/Zero Trust.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class PlatformIntegrationTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _unauthClient;

    public PlatformIntegrationTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _unauthClient = factory.CreateClient();
    }

    // ══════════════════════════════════════════════════════════════
    // Cloud IAM Token Exchange Tests (8.37)
    // ══════════════════════════════════════════════════════════════

    [Fact]
    public async Task CloudIam_ExchangeWithoutAuth_Returns401Or403()
    {
        var response = await _unauthClient.PostAsJsonAsync("/api/v1/token/exchange/cloud", new
        {
            SubjectToken = "fake-token",
            Provider = "aws"
        }, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task CloudIam_ExchangeWithInvalidProvider_ReturnsBadRequest()
    {
        var response = await _adminClient.PostAsJsonAsync("/api/v1/token/exchange/cloud", new
        {
            SubjectToken = "fake-token",
            Provider = "invalid_provider"
        }, TestJsonOptions.SnakeCase);
        // Cloud IAM is disabled by default, so we expect a 400 with error
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        var body = await response.Content.ReadAsStringAsync();
        body.Should().Contain("error");
    }

    [Fact]
    public async Task CloudIam_ExchangeWithMissingToken_ReturnsBadRequest()
    {
        var response = await _adminClient.PostAsJsonAsync("/api/v1/token/exchange/cloud", new
        {
            SubjectToken = "",
            Provider = "aws"
        }, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task CloudIam_TrustCrud_CreateListDelete()
    {
        var createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/cloud-iam/trusts", new
            {
                ClientId = Guid.NewGuid(),
                Provider = 0, // Aws
                TargetIdentifier = "arn:aws:iam::123456789012:role/GatekeeperRole",
                ProviderConfig = "external-id-test",
                Region = "us-east-1",
                IsActive = true
            }, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        var created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        var trustId = created.GetProperty("id").GetString();
        trustId.Should().NotBeNullOrEmpty();
        var clientId = created.GetProperty("client_id").GetString();

        // List trusts for the client
        var listResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/cloud-iam/clients/{clientId}/trusts");
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var list = await listResponse.Content.ReadFromJsonAsync<JsonElement>();
        list.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);

        // Delete
        var deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/cloud-iam/trusts/{trustId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task CloudIam_TrustUpdate_ModifiesFields()
    {
        var createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/cloud-iam/trusts", new
            {
                ClientId = Guid.NewGuid(),
                Provider = 1, // Azure
                TargetIdentifier = "azure-app-id-original",
                ProviderConfig = "tenant-id",
                IsActive = true
            }, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);
        var created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        var trustId = created.GetProperty("id").GetString();

        var updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/cloud-iam/trusts/{trustId}", new
            {
                TargetIdentifier = "azure-app-id-updated",
                ProviderConfig = "new-tenant-id",
                IsActive = false
            }, TestJsonOptions.SnakeCase);
        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var updated = await updateResponse.Content.ReadFromJsonAsync<JsonElement>();
        updated.GetProperty("target_identifier").GetString().Should().Be("azure-app-id-updated");
        updated.GetProperty("is_active").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task CloudIam_DeleteNonExistent_Returns404()
    {
        var response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/cloud-iam/trusts/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ══════════════════════════════════════════════════════════════
    // HRIS Integration Tests (8.38)
    // ══════════════════════════════════════════════════════════════

    [Fact]
    public async Task Hris_ConfigCrud_CreateGetUpdateDelete()
    {
        var configName = $"test-hris-{Guid.NewGuid():N}";

        var createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/hris", new
            {
                Name = configName,
                ProviderType = 0, // BambooHr
                ApiBaseUrl = "https://api.bamboohr.com",
                ApiKey = "test-api-key-12345",
                Subdomain = "testcompany",
                SyncUsers = true,
                SyncGroups = true,
                SyncIntervalMinutes = 60,
                IsEnabled = true
            }, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        var created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        var configId = created.GetProperty("id").GetString();
        configId.Should().NotBeNullOrEmpty();

        // Get
        var getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/hris/{configId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var fetched = await getResponse.Content.ReadFromJsonAsync<JsonElement>();
        fetched.GetProperty("name").GetString().Should().Be(configName);
        fetched.GetProperty("subdomain").GetString().Should().Be("testcompany");

        // Update
        var updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/hris/{configId}", new
            {
                Name = configName,
                ProviderType = 0,
                ApiBaseUrl = "https://api.bamboohr.com",
                ApiKey = "updated-key",
                Subdomain = "newcompany",
                SyncUsers = true,
                SyncGroups = false,
                SyncIntervalMinutes = 30,
                IsEnabled = true
            }, TestJsonOptions.SnakeCase);
        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var updated = await updateResponse.Content.ReadFromJsonAsync<JsonElement>();
        updated.GetProperty("subdomain").GetString().Should().Be("newcompany");
        updated.GetProperty("sync_groups").GetBoolean().Should().BeFalse();

        // Delete
        var deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/hris/{configId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify deleted
        var verifyResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/hris/{configId}");
        verifyResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Hris_ListConfigs_ReturnsArray()
    {
        var response = await _adminClient.GetAsync("/api/v1/admin/hris");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var list = await response.Content.ReadFromJsonAsync<JsonElement>();
        list.ValueKind.Should().Be(JsonValueKind.Array);
    }

    [Fact]
    public async Task Hris_GetNonExistent_Returns404()
    {
        var response = await _adminClient.GetAsync(
            $"/api/v1/admin/hris/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Hris_TriggerSync_WithInvalidConfig_ReturnsError()
    {
        var response = await _adminClient.PostAsync(
            $"/api/v1/admin/hris/{Guid.NewGuid()}/sync", null);
        // Should return 422 (config not found produces sync failure)
        response.StatusCode.Should().Be(HttpStatusCode.UnprocessableEntity);
    }

    [Fact]
    public async Task Hris_TestConnection_WithInvalidConfig_ReturnsFalse()
    {
        var createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/hris", new
            {
                Name = $"test-conn-{Guid.NewGuid():N}",
                ProviderType = 0,
                ApiBaseUrl = "https://invalid.example.com",
                ApiKey = "fake-key",
                Subdomain = "fake",
                SyncUsers = true,
                SyncGroups = false,
                SyncIntervalMinutes = 0,
                IsEnabled = true
            }, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);
        var created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        var configId = created.GetProperty("id").GetString();

        var response = await _adminClient.PostAsync(
            $"/api/v1/admin/hris/{configId}/test", null);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content.ReadFromJsonAsync<JsonElement>();
        result.GetProperty("connected").GetBoolean().Should().BeFalse();

        // Cleanup
        await _adminClient.DeleteAsync($"/api/v1/admin/hris/{configId}");
    }

    [Fact]
    public async Task Hris_WithoutAuth_Returns401Or403()
    {
        var response = await _unauthClient.GetAsync("/api/v1/admin/hris");
        response.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    // ══════════════════════════════════════════════════════════════
    // Service Mesh + Zero Trust Tests (8.39)
    // ══════════════════════════════════════════════════════════════

    [Fact]
    public async Task ServiceMesh_PolicyCrud_CreateListUpdateDelete()
    {
        var policyName = $"test-policy-{Guid.NewGuid():N}";

        var createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/service-mesh/policies", new
            {
                Name = policyName,
                Description = "Test BeyondCorp policy",
                TargetService = "test-service.default.svc.cluster.local",
                MinDeviceTrustScore = 50,
                MaxUserRiskScore = 80,
                AllowedNetworks = "10.0.0.0/8,172.16.0.0/12",
                RequireMfa = true,
                IsActive = true,
                Priority = 10,
                DefaultAction = "Deny"
            }, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        var created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        var policyId = created.GetProperty("id").GetString();
        policyId.Should().NotBeNullOrEmpty();
        created.GetProperty("name").GetString().Should().Be(policyName);
        created.GetProperty("min_device_trust_score").GetInt32().Should().Be(50);

        // List
        var listResponse = await _adminClient.GetAsync(
            "/api/v1/admin/service-mesh/policies");
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var list = await listResponse.Content.ReadFromJsonAsync<JsonElement>();
        list.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);

        // Update
        var updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/service-mesh/policies/{policyId}", new
            {
                Name = policyName,
                TargetService = "updated-service",
                MinDeviceTrustScore = 75,
                MaxUserRiskScore = 60,
                RequireMfa = false,
                IsActive = true,
                Priority = 5,
                DefaultAction = "Allow"
            }, TestJsonOptions.SnakeCase);
        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var updated = await updateResponse.Content.ReadFromJsonAsync<JsonElement>();
        updated.GetProperty("target_service").GetString().Should().Be("updated-service");
        updated.GetProperty("min_device_trust_score").GetInt32().Should().Be(75);

        // Delete
        var deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/service-mesh/policies/{policyId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task ServiceMesh_DeleteNonExistent_Returns404()
    {
        var response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/service-mesh/policies/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ContextAwareAccess_EvaluateWithNoPolicy_ReturnsDecision()
    {
        var response = await _adminClient.PostAsJsonAsync(
            "/api/v1/auth/context-aware-access", new
            {
                TargetService = "nonexistent-service",
                SourceIp = "192.168.1.1"
            }, TestJsonOptions.SnakeCase);
        // Should return 200 or 403 depending on default action
        response.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.Forbidden);

        var result = await response.Content.ReadFromJsonAsync<JsonElement>();
        result.TryGetProperty("allowed", out _).Should().BeTrue();
        result.TryGetProperty("reason", out _).Should().BeTrue();
    }

    [Fact]
    public async Task ContextAwareAccess_EvaluateWithPolicy_EnforcesTrustScore()
    {
        var policyResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/service-mesh/policies", new
            {
                Name = $"strict-policy-{Guid.NewGuid():N}",
                TargetService = "strict-service",
                MinDeviceTrustScore = 90,
                MaxUserRiskScore = 100,
                IsActive = true,
                Priority = 1,
                DefaultAction = "Deny"
            }, TestJsonOptions.SnakeCase);
        policyResponse.StatusCode.Should().Be(HttpStatusCode.Created);
        var policy = await policyResponse.Content.ReadFromJsonAsync<JsonElement>();
        var policyId = policy.GetProperty("id").GetString();

        // Evaluate access — should deny (no device ID = trust score 0 < 90)
        var evalResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/auth/context-aware-access", new
            {
                TargetService = "strict-service",
                SourceIp = "10.0.0.1"
            }, TestJsonOptions.SnakeCase);
        evalResponse.StatusCode.Should().Be(HttpStatusCode.Forbidden);

        var result = await evalResponse.Content.ReadFromJsonAsync<JsonElement>();
        result.GetProperty("allowed").GetBoolean().Should().BeFalse();
        result.GetProperty("reason").GetString().Should().Contain("trust");

        // Cleanup
        await _adminClient.DeleteAsync(
            $"/api/v1/admin/service-mesh/policies/{policyId}");
    }

    [Fact]
    public async Task ContextAwareAccess_EvaluateWithNetworkRestriction_EnforcesCidr()
    {
        var policyResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/service-mesh/policies", new
            {
                Name = $"network-policy-{Guid.NewGuid():N}",
                TargetService = "network-service",
                MinDeviceTrustScore = 0,
                MaxUserRiskScore = 100,
                AllowedNetworks = "10.0.0.0/8",
                IsActive = true,
                Priority = 1,
                DefaultAction = "Deny"
            }, TestJsonOptions.SnakeCase);
        policyResponse.StatusCode.Should().Be(HttpStatusCode.Created);
        var policy = await policyResponse.Content.ReadFromJsonAsync<JsonElement>();
        var policyId = policy.GetProperty("id").GetString();

        // Evaluate with allowed IP
        var allowedResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/auth/context-aware-access", new
            {
                TargetService = "network-service",
                SourceIp = "10.1.2.3"
            }, TestJsonOptions.SnakeCase);
        allowedResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var allowedResult = await allowedResponse.Content.ReadFromJsonAsync<JsonElement>();
        allowedResult.GetProperty("allowed").GetBoolean().Should().BeTrue();

        // Evaluate with denied IP
        var deniedResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/auth/context-aware-access", new
            {
                TargetService = "network-service",
                SourceIp = "192.168.1.1"
            }, TestJsonOptions.SnakeCase);
        deniedResponse.StatusCode.Should().Be(HttpStatusCode.Forbidden);

        var deniedResult = await deniedResponse.Content.ReadFromJsonAsync<JsonElement>();
        deniedResult.GetProperty("allowed").GetBoolean().Should().BeFalse();
        deniedResult.GetProperty("reason").GetString().Should().Contain("not in allowed");

        // Cleanup
        await _adminClient.DeleteAsync(
            $"/api/v1/admin/service-mesh/policies/{policyId}");
    }

    [Fact]
    public async Task ContextAwareAccess_MissingTargetService_ReturnsBadRequest()
    {
        var response = await _adminClient.PostAsJsonAsync(
            "/api/v1/auth/context-aware-access", new
            {
                TargetService = "",
                SourceIp = "10.0.0.1"
            }, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task ContextAwareAccess_WithEvaluatedSignals_ReturnsSignalDetails()
    {
        var policyResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/service-mesh/policies", new
            {
                Name = $"signal-policy-{Guid.NewGuid():N}",
                TargetService = "signal-service",
                MinDeviceTrustScore = 0,
                MaxUserRiskScore = 100,
                IsActive = true,
                Priority = 1,
                DefaultAction = "Allow"
            }, TestJsonOptions.SnakeCase);
        var policy = await policyResponse.Content.ReadFromJsonAsync<JsonElement>();
        var policyId = policy.GetProperty("id").GetString();

        var evalResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/auth/context-aware-access", new
            {
                TargetService = "signal-service",
                SourceIp = "10.0.0.1",
                UserAgent = "Mozilla/5.0 Test",
                HttpMethod = "GET",
                RequestPath = "/api/data"
            }, TestJsonOptions.SnakeCase);
        evalResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await evalResponse.Content.ReadFromJsonAsync<JsonElement>();
        result.GetProperty("allowed").GetBoolean().Should().BeTrue();
        result.GetProperty("policy_name").GetString().Should().NotBeNullOrEmpty();

        if (result.TryGetProperty("evaluated_signals", out var signals)
            && signals.ValueKind != JsonValueKind.Null)
        {
            signals.TryGetProperty("source_ip", out _).Should().BeTrue();
            signals.TryGetProperty("target_service", out _).Should().BeTrue();
        }

        // Cleanup
        await _adminClient.DeleteAsync(
            $"/api/v1/admin/service-mesh/policies/{policyId}");
    }

    [Fact]
    public async Task ContextAwareAccess_WildcardPolicy_MatchesMultipleServices()
    {
        var policyResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/service-mesh/policies", new
            {
                Name = $"wildcard-policy-{Guid.NewGuid():N}",
                TargetService = "payment-*",
                MinDeviceTrustScore = 0,
                MaxUserRiskScore = 100,
                IsActive = true,
                Priority = 1,
                DefaultAction = "Allow"
            }, TestJsonOptions.SnakeCase);
        var policy = await policyResponse.Content.ReadFromJsonAsync<JsonElement>();
        var policyId = policy.GetProperty("id").GetString();

        // Should match "payment-api"
        var matchResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/auth/context-aware-access", new
            {
                TargetService = "payment-api",
                SourceIp = "10.0.0.1"
            }, TestJsonOptions.SnakeCase);
        matchResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var matchResult = await matchResponse.Content.ReadFromJsonAsync<JsonElement>();
        matchResult.GetProperty("allowed").GetBoolean().Should().BeTrue();

        // Cleanup
        await _adminClient.DeleteAsync(
            $"/api/v1/admin/service-mesh/policies/{policyId}");
    }
}
