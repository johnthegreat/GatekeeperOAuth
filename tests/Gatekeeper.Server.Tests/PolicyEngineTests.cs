using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the Phase 6 Policy Engine (ABAC/PBAC):
/// policy set CRUD, policy rule CRUD, evaluation with combining algorithms,
/// permission management, and batch assignment.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class PolicyEngineTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _unauthClient;

    public PolicyEngineTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _unauthClient = factory.CreateClient();
    }

    // ══════════════════════════════════════════════════════════════
    // Policy Set CRUD
    // ══════════════════════════════════════════════════════════════

    [Fact]
    public async Task CreatePolicySet_ReturnsCreated()
    {
        string name = $"test-policy-set-{Guid.NewGuid():N}";

        var request = new
        {
            Name = name,
            Description = "Integration test policy set",
            CombiningAlgorithm = "DenyOverrides",
            IsActive = true
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/policies", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("name").GetString().Should().Be(name);
        root.GetProperty("combining_algorithm").GetString().Should().Be("DenyOverrides");
        root.GetProperty("is_active").GetBoolean().Should().BeTrue();
        root.GetProperty("id").GetGuid().Should().NotBeEmpty();
    }

    [Fact]
    public async Task GetPolicySet_ById_ReturnsPolicySet()
    {
        Guid policySetId = await CreatePolicySetAsync("get-test");

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/policies/{policySetId}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("id").GetGuid().Should().Be(policySetId);
    }

    [Fact]
    public async Task GetPolicySet_NonExistent_Returns404()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/policies/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ListPolicySets_ReturnsAllSets()
    {
        await CreatePolicySetAsync("list-a");
        await CreatePolicySetAsync("list-b");

        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/policies");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetArrayLength().Should().BeGreaterThanOrEqualTo(2);
    }

    [Fact]
    public async Task UpdatePolicySet_ReturnsUpdated()
    {
        Guid policySetId = await CreatePolicySetAsync("update-test");

        var updateRequest = new
        {
            Name = $"updated-{Guid.NewGuid():N}",
            CombiningAlgorithm = "AllowOverrides",
            IsActive = false
        };

        HttpResponseMessage response = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/policies/{policySetId}", updateRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("combining_algorithm").GetString().Should().Be("AllowOverrides");
        doc.RootElement.GetProperty("is_active").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task UpdatePolicySet_NonExistent_Returns404()
    {
        var updateRequest = new { Name = "nope" };
        HttpResponseMessage response = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/policies/{Guid.NewGuid()}", updateRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task DeletePolicySet_Returns204()
    {
        Guid policySetId = await CreatePolicySetAsync("delete-test");

        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/policies/{policySetId}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify it's gone.
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/policies/{policySetId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task DeletePolicySet_NonExistent_Returns404()
    {
        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/policies/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ══════════════════════════════════════════════════════════════
    // Policy Rule CRUD
    // ══════════════════════════════════════════════════════════════

    [Fact]
    public async Task CreateRule_ReturnsCreated()
    {
        Guid policySetId = await CreatePolicySetAsync("rule-create");

        var ruleRequest = new
        {
            Name = $"allow-admin-{Guid.NewGuid():N}",
            Effect = "Allow",
            ConditionsJson = """[{"attribute":"subject.role","operator":"equals","value":"admin"}]""",
            Priority = 10,
            IsActive = true
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/policies/{policySetId}/rules", ruleRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("effect").GetString().Should().Be("Allow");
        doc.RootElement.GetProperty("priority").GetInt32().Should().Be(10);
    }

    [Fact]
    public async Task CreateRule_InvalidEffect_Returns400()
    {
        Guid policySetId = await CreatePolicySetAsync("rule-bad-effect");

        var ruleRequest = new
        {
            Name = $"bad-effect-{Guid.NewGuid():N}",
            Effect = "Invalid",
            Priority = 10
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/policies/{policySetId}/rules", ruleRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task UpdateRule_ReturnsUpdated()
    {
        Guid policySetId = await CreatePolicySetAsync("rule-update");
        Guid ruleId = await CreateRuleAsync(policySetId, "update-rule", "Allow");

        var updateRequest = new
        {
            Effect = "Deny",
            Priority = 5
        };

        HttpResponseMessage response = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/policies/{policySetId}/rules/{ruleId}", updateRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("effect").GetString().Should().Be("Deny");
        doc.RootElement.GetProperty("priority").GetInt32().Should().Be(5);
    }

    [Fact]
    public async Task DeleteRule_Returns204()
    {
        Guid policySetId = await CreatePolicySetAsync("rule-delete");
        Guid ruleId = await CreateRuleAsync(policySetId, "delete-rule", "Allow");

        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/policies/{policySetId}/rules/{ruleId}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task DeleteRule_NonExistent_Returns404()
    {
        Guid policySetId = await CreatePolicySetAsync("rule-delete-404");

        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/policies/{policySetId}/rules/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ══════════════════════════════════════════════════════════════
    // Policy Evaluation
    // ══════════════════════════════════════════════════════════════

    [Fact]
    public async Task Evaluate_SimpleAllow_ReturnsAllowed()
    {
        Guid policySetId = await CreatePolicySetAsync("eval-allow", "DenyOverrides");

        await CreateRuleAsync(policySetId, "allow-admin", "Allow",
            """[{"attribute":"subject.role","operator":"equals","value":"admin"}]""");

        var evalRequest = new
        {
            SubjectAttributes = new Dictionary<string, object> { ["role"] = "admin" },
            ResourceAttributes = new Dictionary<string, object>(),
            Action = "read",
            EnvironmentAttributes = new Dictionary<string, object>(),
            PolicySetId = policySetId
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/policies/evaluate", evalRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("allowed").GetBoolean().Should().BeTrue();
        doc.RootElement.GetProperty("effect").GetString().Should().Be("Allow");
    }

    [Fact]
    public async Task Evaluate_SimpleDeny_ReturnsDenied()
    {
        Guid policySetId = await CreatePolicySetAsync("eval-deny", "DenyOverrides");

        await CreateRuleAsync(policySetId, "deny-all", "Deny",
            """[{"attribute":"action","operator":"equals","value":"delete"}]""");

        var evalRequest = new
        {
            SubjectAttributes = new Dictionary<string, object>(),
            ResourceAttributes = new Dictionary<string, object>(),
            Action = "delete",
            EnvironmentAttributes = new Dictionary<string, object>(),
            PolicySetId = policySetId
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/policies/evaluate", evalRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("allowed").GetBoolean().Should().BeFalse();
        doc.RootElement.GetProperty("effect").GetString().Should().Be("Deny");
    }

    [Fact]
    public async Task Evaluate_DenyOverrides_DenyWins()
    {
        Guid policySetId = await CreatePolicySetAsync("eval-deny-overrides", "DenyOverrides");

        await CreateRuleAsync(policySetId, "allow-read", "Allow",
            """[{"attribute":"action","operator":"equals","value":"read"}]""", priority: 10);

        await CreateRuleAsync(policySetId, "deny-restricted", "Deny",
            """[{"attribute":"resource.classification","operator":"equals","value":"restricted"}]""", priority: 20);

        var evalRequest = new
        {
            SubjectAttributes = new Dictionary<string, object>(),
            ResourceAttributes = new Dictionary<string, object> { ["classification"] = "restricted" },
            Action = "read",
            EnvironmentAttributes = new Dictionary<string, object>(),
            PolicySetId = policySetId
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/policies/evaluate", evalRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("allowed").GetBoolean().Should().BeFalse();
        doc.RootElement.GetProperty("effect").GetString().Should().Be("Deny");
    }

    [Fact]
    public async Task Evaluate_AllowOverrides_AllowWins()
    {
        Guid policySetId = await CreatePolicySetAsync("eval-allow-overrides", "AllowOverrides");

        await CreateRuleAsync(policySetId, "deny-default", "Deny",
            """[{"attribute":"action","operator":"equals","value":"read"}]""", priority: 10);

        await CreateRuleAsync(policySetId, "allow-admin", "Allow",
            """[{"attribute":"subject.role","operator":"equals","value":"superadmin"}]""", priority: 20);

        var evalRequest = new
        {
            SubjectAttributes = new Dictionary<string, object> { ["role"] = "superadmin" },
            ResourceAttributes = new Dictionary<string, object>(),
            Action = "read",
            EnvironmentAttributes = new Dictionary<string, object>(),
            PolicySetId = policySetId
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/policies/evaluate", evalRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("allowed").GetBoolean().Should().BeTrue();
        doc.RootElement.GetProperty("effect").GetString().Should().Be("Allow");
    }

    [Fact]
    public async Task Evaluate_FirstApplicable_FirstMatchWins()
    {
        Guid policySetId = await CreatePolicySetAsync("eval-first-applicable", "FirstApplicable");

        // First rule (priority 1) denies if action=delete.
        await CreateRuleAsync(policySetId, "deny-delete", "Deny",
            """[{"attribute":"action","operator":"equals","value":"delete"}]""", priority: 1);

        // Second rule (priority 2) allows everything.
        await CreateRuleAsync(policySetId, "allow-all", "Allow",
            "[]", priority: 2);

        var evalRequest = new
        {
            SubjectAttributes = new Dictionary<string, object>(),
            ResourceAttributes = new Dictionary<string, object>(),
            Action = "delete",
            EnvironmentAttributes = new Dictionary<string, object>(),
            PolicySetId = policySetId
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/policies/evaluate", evalRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        // First applicable is the deny-delete rule.
        doc.RootElement.GetProperty("allowed").GetBoolean().Should().BeFalse();
        doc.RootElement.GetProperty("effect").GetString().Should().Be("Deny");
    }

    [Fact]
    public async Task Evaluate_AbacConditions_SubjectRoleEquals()
    {
        Guid policySetId = await CreatePolicySetAsync("eval-abac-role", "DenyOverrides");

        await CreateRuleAsync(policySetId, "allow-editors", "Allow",
            """[{"attribute":"subject.role","operator":"equals","value":"editor"}]""");

        // Should be allowed for editors.
        var allowedRequest = new
        {
            SubjectAttributes = new Dictionary<string, object> { ["role"] = "editor" },
            ResourceAttributes = new Dictionary<string, object>(),
            Action = "write",
            EnvironmentAttributes = new Dictionary<string, object>(),
            PolicySetId = policySetId
        };

        HttpResponseMessage allowedResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/policies/evaluate", allowedRequest, TestJsonOptions.SnakeCase);
        string allowedJson = await allowedResponse.Content.ReadAsStringAsync();
        using JsonDocument allowedDoc = JsonDocument.Parse(allowedJson);
        allowedDoc.RootElement.GetProperty("allowed").GetBoolean().Should().BeTrue();

        // Should be denied for non-editors.
        var deniedRequest = new
        {
            SubjectAttributes = new Dictionary<string, object> { ["role"] = "viewer" },
            ResourceAttributes = new Dictionary<string, object>(),
            Action = "write",
            EnvironmentAttributes = new Dictionary<string, object>(),
            PolicySetId = policySetId
        };

        HttpResponseMessage deniedResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/policies/evaluate", deniedRequest, TestJsonOptions.SnakeCase);
        string deniedJson = await deniedResponse.Content.ReadAsStringAsync();
        using JsonDocument deniedDoc = JsonDocument.Parse(deniedJson);
        deniedDoc.RootElement.GetProperty("allowed").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task Evaluate_InOperator_MatchesMultipleValues()
    {
        Guid policySetId = await CreatePolicySetAsync("eval-in-op", "DenyOverrides");

        await CreateRuleAsync(policySetId, "allow-devops-roles", "Allow",
            """[{"attribute":"subject.role","operator":"in","value":"admin,devops,sre"}]""");

        var evalRequest = new
        {
            SubjectAttributes = new Dictionary<string, object> { ["role"] = "devops" },
            ResourceAttributes = new Dictionary<string, object>(),
            Action = "deploy",
            EnvironmentAttributes = new Dictionary<string, object>(),
            PolicySetId = policySetId
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/policies/evaluate", evalRequest, TestJsonOptions.SnakeCase);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("allowed").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task Evaluate_NoPolicySets_ReturnsDeny()
    {
        var evalRequest = new
        {
            SubjectAttributes = new Dictionary<string, object>(),
            ResourceAttributes = new Dictionary<string, object>(),
            Action = "read",
            EnvironmentAttributes = new Dictionary<string, object>(),
            PolicySetId = Guid.NewGuid() // Non-existent set
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/policies/evaluate", evalRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("allowed").GetBoolean().Should().BeFalse();
    }

    // ══════════════════════════════════════════════════════════════
    // Fine-Grained Permissions
    // ══════════════════════════════════════════════════════════════

    [Fact]
    public async Task CreatePermission_ReturnsCreated()
    {
        string name = $"test:permission:{Guid.NewGuid():N}";

        var request = new
        {
            Name = name,
            Description = "Test permission",
            Resource = "test-resource",
            Action = "read"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/permissions", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("name").GetString().Should().Be(name);
        doc.RootElement.GetProperty("resource").GetString().Should().Be("test-resource");
        doc.RootElement.GetProperty("action").GetString().Should().Be("read");
    }

    [Fact]
    public async Task ListPermissions_ReturnsAll()
    {
        string name1 = $"perm:list:a:{Guid.NewGuid():N}";
        string name2 = $"perm:list:b:{Guid.NewGuid():N}";
        await CreatePermissionAsync(name1, "res", "read");
        await CreatePermissionAsync(name2, "res", "write");

        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/permissions");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetArrayLength().Should().BeGreaterThanOrEqualTo(2);
    }

    [Fact]
    public async Task DeletePermission_Returns204()
    {
        string name = $"perm:delete:{Guid.NewGuid():N}";
        Guid permId = await CreatePermissionAsync(name, "res", "delete");

        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/permissions/{permId}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task CreatePermission_Duplicate_Returns409()
    {
        string name = $"perm:dup:{Guid.NewGuid():N}";
        await CreatePermissionAsync(name, "res", "read");

        var request = new
        {
            Name = name,
            Resource = "res",
            Action = "read"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/permissions", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Conflict);
    }

    [Fact]
    public async Task BatchAssignPermissions_ReturnsAssignedCount()
    {
        // Create a role first.
        var roleRequest = new
        {
            Name = $"batch-test-role-{Guid.NewGuid():N}",
            Description = "Role for batch permission test"
        };
        HttpResponseMessage roleResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/roles", roleRequest, TestJsonOptions.SnakeCase);
        roleResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        string roleJson = await roleResponse.Content.ReadAsStringAsync();
        using JsonDocument roleDoc = JsonDocument.Parse(roleJson);
        Guid roleId = roleDoc.RootElement.GetProperty("id").GetGuid();

        // Batch assign permissions.
        var batchRequest = new
        {
            Permissions = new[] { "users:read", "users:write", "clients:read" }
        };

        HttpResponseMessage batchResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/roles/{roleId}/permissions/batch", batchRequest, TestJsonOptions.SnakeCase);

        batchResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string batchJson = await batchResponse.Content.ReadAsStringAsync();
        using JsonDocument batchDoc = JsonDocument.Parse(batchJson);
        batchDoc.RootElement.GetProperty("assigned_count").GetInt32().Should().Be(3);
    }

    [Fact]
    public async Task BatchAssignPermissions_SkipsDuplicates()
    {
        var roleRequest = new
        {
            Name = $"batch-dup-role-{Guid.NewGuid():N}",
            Description = "Role for duplicate batch test"
        };
        HttpResponseMessage roleResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/roles", roleRequest, TestJsonOptions.SnakeCase);
        roleResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        string roleJson = await roleResponse.Content.ReadAsStringAsync();
        using JsonDocument roleDoc = JsonDocument.Parse(roleJson);
        Guid roleId = roleDoc.RootElement.GetProperty("id").GetGuid();

        // First batch.
        var firstBatch = new { Permissions = new[] { "perm:a", "perm:b" } };
        await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/roles/{roleId}/permissions/batch", firstBatch, TestJsonOptions.SnakeCase);

        // Second batch with overlap.
        var secondBatch = new { Permissions = new[] { "perm:b", "perm:c" } };
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/roles/{roleId}/permissions/batch", secondBatch, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        // Only perm:c should be newly assigned (perm:b already exists).
        doc.RootElement.GetProperty("assigned_count").GetInt32().Should().Be(1);
    }

    // ══════════════════════════════════════════════════════════════
    // Auth Guard
    // ══════════════════════════════════════════════════════════════

    [Fact]
    public async Task AdminPolicies_Unauthenticated_Returns401()
    {
        HttpResponseMessage response = await _unauthClient.GetAsync("/api/v1/admin/policies");
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task AdminPermissions_Unauthenticated_Returns401()
    {
        HttpResponseMessage response = await _unauthClient.GetAsync("/api/v1/admin/permissions");
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ══════════════════════════════════════════════════════════════
    // Helpers
    // ══════════════════════════════════════════════════════════════

    private async Task<Guid> CreatePolicySetAsync(
        string nameSuffix, string combiningAlgorithm = "DenyOverrides")
    {
        var request = new
        {
            Name = $"test-ps-{nameSuffix}-{Guid.NewGuid():N}",
            Description = $"Test policy set {nameSuffix}",
            CombiningAlgorithm = combiningAlgorithm,
            IsActive = true
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/policies", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().BeOneOf(HttpStatusCode.Created, HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }

    private async Task<Guid> CreateRuleAsync(
        Guid policySetId, string nameSuffix, string effect,
        string? conditionsJson = null, int priority = 100)
    {
        var request = new
        {
            Name = $"test-rule-{nameSuffix}-{Guid.NewGuid():N}",
            Effect = effect,
            ConditionsJson = conditionsJson ?? "[]",
            Priority = priority,
            IsActive = true
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/policies/{policySetId}/rules", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().BeOneOf(HttpStatusCode.Created, HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }

    private async Task<Guid> CreatePermissionAsync(
        string name, string resource, string action)
    {
        var request = new
        {
            Name = name,
            Description = $"Test permission {name}",
            Resource = resource,
            Action = action
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/permissions", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().BeOneOf(HttpStatusCode.Created, HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }
}
