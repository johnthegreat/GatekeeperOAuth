using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the Admin Auth Flows controller.
/// Covers CRUD operations, steps management, dry-run validation,
/// and per-tenant default flow assignment.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class AuthFlowAdminTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;

    public AuthFlowAdminTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
    }

    // ── List ────────────────────────────────────────────────────────

    [Fact]
    public async Task ListFlows_Empty_ReturnsOk()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/auth-flows");
        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    // ── Create ──────────────────────────────────────────────────────

    [Fact]
    public async Task CreateFlow_ValidRequest_ReturnsCreated()
    {
        var request = new
        {
            name = "Standard Login Flow",
            description = "Default login with password + optional MFA",
            steps = new[]
            {
                new { step_type = "PasswordVerify", order = 1, condition = (string?)null, config = (object?)null },
                new { step_type = "MfaChallenge", order = 2, condition = "user.mfa_enabled == true", config = (object?)null }
            },
            is_default = false,
            is_active = true
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        JsonElement body = await response.Content.ReadFromJsonAsync<JsonElement>();
        body.GetProperty("name").GetString().Should().Be("Standard Login Flow");
        body.GetProperty("description").GetString().Should().Contain("password");
        body.GetProperty("is_active").GetBoolean().Should().BeTrue();
        body.GetProperty("steps").GetArrayLength().Should().Be(2);
    }

    [Fact]
    public async Task CreateFlow_MissingName_ReturnsBadRequest()
    {
        var request = new
        {
            description = "No name provided"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── Full CRUD Lifecycle ─────────────────────────────────────────

    [Fact]
    public async Task FullCrudLifecycle_AuthFlow_Succeeds()
    {
        // Create
        var createRequest = new
        {
            name = "CRUD Test Flow",
            description = "Test flow for CRUD lifecycle",
            steps = new[]
            {
                new { step_type = "PasswordVerify", order = 1, condition = (string?)null, config = (object?)null }
            },
            is_active = true
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", createRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string flowId = created.GetProperty("id").GetString()!;

        // Read
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/auth-flows/{flowId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement fetched = await getResponse.Content.ReadFromJsonAsync<JsonElement>();
        fetched.GetProperty("name").GetString().Should().Be("CRUD Test Flow");

        // Update
        var updateRequest = new
        {
            name = "Updated Flow",
            description = "Updated description",
            is_active = false
        };

        HttpResponseMessage updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/auth-flows/{flowId}", updateRequest, TestJsonOptions.SnakeCase);
        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement updated = await updateResponse.Content.ReadFromJsonAsync<JsonElement>();
        updated.GetProperty("name").GetString().Should().Be("Updated Flow");
        updated.GetProperty("is_active").GetBoolean().Should().BeFalse();

        // Delete
        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/auth-flows/{flowId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify deleted
        HttpResponseMessage afterDelete = await _adminClient.GetAsync(
            $"/api/v1/admin/auth-flows/{flowId}");
        afterDelete.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Not Found Cases ─────────────────────────────────────────────

    [Fact]
    public async Task GetFlow_NonExistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/auth-flows/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task UpdateFlow_NonExistent_ReturnsNotFound()
    {
        var request = new { name = "Ghost Flow" };
        HttpResponseMessage response = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/auth-flows/{Guid.NewGuid()}", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task DeleteFlow_NonExistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/auth-flows/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Steps Endpoints ─────────────────────────────────────────────

    [Fact]
    public async Task GetSteps_ReturnsOrderedSteps()
    {
        // Create a flow with steps
        var createRequest = new
        {
            name = "Steps Test Flow",
            steps = new[]
            {
                new { step_type = "ConsentPrompt", order = 3, condition = (string?)null, config = (object?)null },
                new { step_type = "PasswordVerify", order = 1, condition = (string?)null, config = (object?)null },
                new { step_type = "MfaChallenge", order = 2, condition = (string?)null, config = (object?)null }
            }
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", createRequest, TestJsonOptions.SnakeCase);
        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string flowId = created.GetProperty("id").GetString()!;

        // Get steps
        HttpResponseMessage stepsResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/auth-flows/{flowId}/steps");
        stepsResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement steps = await stepsResponse.Content.ReadFromJsonAsync<JsonElement>();
        steps.GetArrayLength().Should().Be(3);
    }

    [Fact]
    public async Task UpdateSteps_ReplacesAllSteps()
    {
        // Create a flow
        var createRequest = new
        {
            name = "Update Steps Flow",
            steps = new[]
            {
                new { step_type = "PasswordVerify", order = 1, condition = (string?)null, config = (object?)null }
            }
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", createRequest, TestJsonOptions.SnakeCase);
        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string flowId = created.GetProperty("id").GetString()!;

        // Replace steps
        var newSteps = new[]
        {
            new { step_type = "PasswordVerify", order = 1, condition = (string?)null, config = (object?)null },
            new { step_type = "MfaChallenge", order = 2, condition = (string?)null, config = (object?)null },
            new { step_type = "ConsentPrompt", order = 3, condition = (string?)null, config = (object?)null }
        };

        HttpResponseMessage updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/auth-flows/{flowId}/steps", newSteps, TestJsonOptions.SnakeCase);
        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Verify
        HttpResponseMessage stepsResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/auth-flows/{flowId}/steps");
        JsonElement steps = await stepsResponse.Content.ReadFromJsonAsync<JsonElement>();
        steps.GetArrayLength().Should().Be(3);
    }

    [Fact]
    public async Task GetSteps_NonExistentFlow_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/auth-flows/{Guid.NewGuid()}/steps");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Dry-Run Validation ──────────────────────────────────────────

    [Fact]
    public async Task TestFlow_ValidSteps_ReturnsValid()
    {
        var createRequest = new
        {
            name = "DryRun Test Flow",
            steps = new[]
            {
                new { step_type = "PasswordVerify", order = 1, condition = (string?)null, config = (object?)null },
                new { step_type = "MfaChallenge", order = 2, condition = (string?)null, config = (object?)null }
            }
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", createRequest, TestJsonOptions.SnakeCase);
        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string flowId = created.GetProperty("id").GetString()!;

        HttpResponseMessage testResponse = await _adminClient.PostAsync(
            $"/api/v1/admin/auth-flows/{flowId}/test", null);
        testResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement result = await testResponse.Content.ReadFromJsonAsync<JsonElement>();
        result.GetProperty("step_count").GetInt32().Should().Be(2);
        result.GetProperty("flow_name").GetString().Should().Be("DryRun Test Flow");
    }

    [Fact]
    public async Task TestFlow_EmptySteps_ReturnsWarnings()
    {
        var createRequest = new
        {
            name = "Empty Steps Flow"
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", createRequest, TestJsonOptions.SnakeCase);
        JsonElement created = await createResponse.Content.ReadFromJsonAsync<JsonElement>();
        string flowId = created.GetProperty("id").GetString()!;

        HttpResponseMessage testResponse = await _adminClient.PostAsync(
            $"/api/v1/admin/auth-flows/{flowId}/test", null);
        testResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement result = await testResponse.Content.ReadFromJsonAsync<JsonElement>();
        result.GetProperty("step_count").GetInt32().Should().Be(0);
        result.GetProperty("warnings").GetArrayLength().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task TestFlow_NonExistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.PostAsync(
            $"/api/v1/admin/auth-flows/{Guid.NewGuid()}/test", null);
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Default Flow Assignment ─────────────────────────────────────

    [Fact]
    public async Task SetDefault_ClearsExistingDefault()
    {
        // Create first flow as default
        var request1 = new
        {
            name = "First Default Flow",
            is_default = true
        };

        HttpResponseMessage createResponse1 = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", request1, TestJsonOptions.SnakeCase);
        JsonElement created1 = await createResponse1.Content.ReadFromJsonAsync<JsonElement>();
        string flowId1 = created1.GetProperty("id").GetString()!;
        created1.GetProperty("is_default").GetBoolean().Should().BeTrue();

        // Create second flow as default — should clear first
        var request2 = new
        {
            name = "Second Default Flow",
            is_default = true
        };

        HttpResponseMessage createResponse2 = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", request2, TestJsonOptions.SnakeCase);
        JsonElement created2 = await createResponse2.Content.ReadFromJsonAsync<JsonElement>();
        created2.GetProperty("is_default").GetBoolean().Should().BeTrue();

        // Verify first is no longer default
        HttpResponseMessage getResponse1 = await _adminClient.GetAsync(
            $"/api/v1/admin/auth-flows/{flowId1}");
        JsonElement fetched1 = await getResponse1.Content.ReadFromJsonAsync<JsonElement>();
        fetched1.GetProperty("is_default").GetBoolean().Should().BeFalse();
    }
}
