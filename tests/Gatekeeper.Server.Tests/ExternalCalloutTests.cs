using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for External Callouts + Rules Engine (Phase 6 Stream 11: tasks 6.42-6.44).
/// Validates callout CRUD operations and JSON rules engine evaluation.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class ExternalCalloutTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;

    public ExternalCalloutTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
    }

    // ── Callout CRUD ──────────────────────────────────────────────

    [Fact]
    public async Task CreateCallout_ValidRequest_Returns201()
    {
        var request = new
        {
            Name = "Pre-Token Callout",
            Url = "https://example.com/callout",
            TriggerPoint = "PreToken",
            TimeoutMs = 3000,
            MaxRetries = 2,
            IsAsync = false,
            IsActive = true,
            CustomHeaders = new Dictionary<string, string>
            {
                ["X-Custom-Header"] = "test-value"
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/admin/callouts", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("id").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("name").GetString().Should().Be("Pre-Token Callout");
        root.GetProperty("url").GetString().Should().Be("https://example.com/callout");
        root.GetProperty("trigger_point").GetString().Should().Be("PreToken");
        root.GetProperty("timeout_ms").GetInt32().Should().Be(3000);
        root.GetProperty("max_retries").GetInt32().Should().Be(2);
        root.GetProperty("is_async").GetBoolean().Should().BeFalse();
        root.GetProperty("is_active").GetBoolean().Should().BeTrue();
        root.GetProperty("custom_headers").GetProperty("X-Custom-Header").GetString()
            .Should().Be("test-value");
    }

    [Fact]
    public async Task CreateCallout_MissingName_Returns400()
    {
        var request = new
        {
            Name = "",
            Url = "https://example.com/callout",
            TriggerPoint = "PreToken"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/admin/callouts", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task CreateCallout_InvalidUrl_Returns400()
    {
        var request = new
        {
            Name = "Bad URL",
            Url = "not-a-url",
            TriggerPoint = "PreToken"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/admin/callouts", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task CreateCallout_InvalidTriggerPoint_Returns400()
    {
        var request = new
        {
            Name = "Bad Trigger",
            Url = "https://example.com/callout",
            TriggerPoint = "InvalidTrigger"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/admin/callouts", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task ListCallouts_ReturnsArray()
    {
        // Create a callout to ensure at least one exists
        await CreateTestCalloutAsync("List-Test Callout");

        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/callouts");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.ValueKind.Should().Be(JsonValueKind.Array);
        doc.RootElement.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);
    }

    [Fact]
    public async Task DeleteCallout_Exists_Returns204()
    {
        Guid calloutId = await CreateTestCalloutAsync("Delete-Me Callout");

        HttpResponseMessage response = await _adminClient.DeleteAsync($"/api/v1/admin/callouts/{calloutId}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify it no longer appears in the list
        HttpResponseMessage listResponse = await _adminClient.GetAsync("/api/v1/admin/callouts");
        string json = await listResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        bool found = false;
        foreach (JsonElement element in doc.RootElement.EnumerateArray())
        {
            if (element.GetProperty("id").GetString() == calloutId.ToString())
            {
                found = true;
                break;
            }
        }
        found.Should().BeFalse();
    }

    [Fact]
    public async Task DeleteCallout_NotExists_Returns404()
    {
        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/callouts/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task CreateCallout_DefaultValues_Applied()
    {
        var request = new
        {
            Name = "Default Values Callout",
            Url = "https://example.com/callout",
            TriggerPoint = "PostLogin"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/admin/callouts", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("timeout_ms").GetInt32().Should().Be(5000);
        root.GetProperty("max_retries").GetInt32().Should().Be(1);
        root.GetProperty("is_async").GetBoolean().Should().BeFalse();
        root.GetProperty("is_active").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task CreateCallout_AllTriggerPoints_Accepted()
    {
        string[] validTriggerPoints = ["PreToken", "PostLogin", "PreRegistration", "PostRegistration"];

        foreach (string triggerPoint in validTriggerPoints)
        {
            var request = new
            {
                Name = $"Trigger-{triggerPoint}",
                Url = "https://example.com/callout",
                TriggerPoint = triggerPoint
            };

            HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/admin/callouts", request, TestJsonOptions.SnakeCase);

            response.StatusCode.Should().Be(HttpStatusCode.Created,
                $"Expected 201 for trigger point '{triggerPoint}'");
        }
    }

    // ── Rules Engine ──────────────────────────────────────────────

    [Fact]
    public async Task EvaluateRule_SimpleMatch_ReturnsMatched()
    {
        var request = new
        {
            RuleDefinitionJson = """{"name":"admin-only","conditions":[{"field":"role","operator":"equals","value":"admin"}],"action":"allow"}""",
            Context = new Dictionary<string, object>
            {
                ["role"] = "admin"
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("matched").GetBoolean().Should().BeTrue();
        root.GetProperty("rule_name").GetString().Should().Be("admin-only");
        root.GetProperty("action").GetString().Should().Be("allow");
    }

    [Fact]
    public async Task EvaluateRule_NonMatch_ReturnsNotMatched()
    {
        var request = new
        {
            RuleDefinitionJson = """{"name":"admin-only","conditions":[{"field":"role","operator":"equals","value":"admin"}],"action":"allow"}""",
            Context = new Dictionary<string, object>
            {
                ["role"] = "user"
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("matched").GetBoolean().Should().BeFalse();
        root.GetProperty("action").ValueKind.Should().Be(JsonValueKind.Null);
    }

    [Fact]
    public async Task EvaluateRule_MultipleConditionsAndLogic_AllMatch()
    {
        var request = new
        {
            RuleDefinitionJson = """{"name":"high-risk","conditions":[{"field":"role","operator":"equals","value":"admin"},{"field":"ip_country","operator":"equals","value":"US"},{"field":"login_count","operator":"greater_than","value":5}],"action":"stepUp"}""",
            Context = new Dictionary<string, object>
            {
                ["role"] = "admin",
                ["ip_country"] = "US",
                ["login_count"] = 10
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("matched").GetBoolean().Should().BeTrue();
        root.GetProperty("action").GetString().Should().Be("stepUp");
        root.GetProperty("reasons").GetArrayLength().Should().Be(3);
    }

    [Fact]
    public async Task EvaluateRule_MultipleConditionsAndLogic_OneFailsNoMatch()
    {
        var request = new
        {
            RuleDefinitionJson = """{"name":"multi-cond","conditions":[{"field":"role","operator":"equals","value":"admin"},{"field":"ip_country","operator":"equals","value":"US"}],"action":"allow"}""",
            Context = new Dictionary<string, object>
            {
                ["role"] = "admin",
                ["ip_country"] = "UK"
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("matched").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task EvaluateRule_NotEqualsOperator_Matches()
    {
        var request = new
        {
            RuleDefinitionJson = """{"name":"not-guest","conditions":[{"field":"role","operator":"not_equals","value":"guest"}],"action":"allow"}""",
            Context = new Dictionary<string, object>
            {
                ["role"] = "admin"
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("matched").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task EvaluateRule_ContainsOperator_Matches()
    {
        var request = new
        {
            RuleDefinitionJson = """{"name":"email-domain","conditions":[{"field":"email","operator":"contains","value":"@company.com"}],"action":"allow"}""",
            Context = new Dictionary<string, object>
            {
                ["email"] = "user@company.com"
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("matched").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task EvaluateRule_InOperator_Matches()
    {
        var request = new
        {
            RuleDefinitionJson = """{"name":"allowed-roles","conditions":[{"field":"role","operator":"in","value":["admin","moderator","editor"]}],"action":"allow"}""",
            Context = new Dictionary<string, object>
            {
                ["role"] = "moderator"
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("matched").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task EvaluateRule_ExistsOperator_Matches()
    {
        var request = new
        {
            RuleDefinitionJson = """{"name":"has-email","conditions":[{"field":"email","operator":"exists"}],"action":"allow"}""",
            Context = new Dictionary<string, object>
            {
                ["email"] = "user@test.com"
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("matched").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task EvaluateRule_ExistsOperator_NoMatch()
    {
        var request = new
        {
            RuleDefinitionJson = """{"name":"has-phone","conditions":[{"field":"phone","operator":"exists"}],"action":"deny"}""",
            Context = new Dictionary<string, object>
            {
                ["email"] = "user@test.com"
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("matched").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task EvaluateRule_LessThanOperator_Matches()
    {
        var request = new
        {
            RuleDefinitionJson = """{"name":"low-risk","conditions":[{"field":"risk_score","operator":"less_than","value":50}],"action":"allow"}""",
            Context = new Dictionary<string, object>
            {
                ["risk_score"] = 25
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("matched").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task EvaluateRule_MissingRuleJson_Returns400()
    {
        var request = new
        {
            RuleDefinitionJson = "",
            Context = new Dictionary<string, object>
            {
                ["role"] = "admin"
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task EvaluateRule_EmptyContext_Returns400()
    {
        var request = new
        {
            RuleDefinitionJson = """{"name":"test","conditions":[],"action":"allow"}""",
            Context = new Dictionary<string, object>()
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task EvaluateRule_InvalidJson_ReturnsNotMatched()
    {
        var request = new
        {
            RuleDefinitionJson = "this is not json",
            Context = new Dictionary<string, object>
            {
                ["role"] = "admin"
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("matched").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task EvaluateRule_DenyAction_ReturnsDenyWhenMatched()
    {
        var request = new
        {
            RuleDefinitionJson = """{"name":"block-guest","conditions":[{"field":"role","operator":"equals","value":"guest"}],"action":"deny"}""",
            Context = new Dictionary<string, object>
            {
                ["role"] = "guest"
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("matched").GetBoolean().Should().BeTrue();
        root.GetProperty("action").GetString().Should().Be("deny");
    }

    [Fact]
    public async Task EvaluateRule_FieldNotInContext_NoMatch()
    {
        var request = new
        {
            RuleDefinitionJson = """{"name":"needs-role","conditions":[{"field":"role","operator":"equals","value":"admin"}],"action":"allow"}""",
            Context = new Dictionary<string, object>
            {
                ["email"] = "user@test.com"
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("matched").GetBoolean().Should().BeFalse();
    }

    // ── Auth Guard Tests ──────────────────────────────────────────

    [Fact]
    public async Task CalloutEndpoints_WithoutApiKey_Returns401Or403()
    {
        HttpClient unauthClient = _factory.CreateClient();

        HttpResponseMessage listResponse = await unauthClient.GetAsync("/api/v1/admin/callouts");
        // Admin endpoints should require API key
        listResponse.StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task RulesEndpoint_WithoutApiKey_Returns401Or403()
    {
        HttpClient unauthClient = _factory.CreateClient();

        var request = new
        {
            RuleDefinitionJson = """{"name":"test","conditions":[],"action":"allow"}""",
            Context = new Dictionary<string, object> { ["role"] = "admin" }
        };

        HttpResponseMessage response = await unauthClient.PostAsJsonAsync(
            "/api/v1/admin/rules/evaluate", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    // ── Helper Methods ────────────────────────────────────────────

    /// <summary>
    /// Creates a test callout and returns its ID.
    /// </summary>
    private async Task<Guid> CreateTestCalloutAsync(
        string name,
        string triggerPoint = "PreToken",
        string url = "https://example.com/callout")
    {
        var request = new
        {
            Name = name,
            Url = url,
            TriggerPoint = triggerPoint,
            TimeoutMs = 5000,
            MaxRetries = 1,
            IsAsync = false,
            IsActive = true
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/admin/callouts", request, TestJsonOptions.SnakeCase);
        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return Guid.Parse(doc.RootElement.GetProperty("id").GetString()!);
    }
}
