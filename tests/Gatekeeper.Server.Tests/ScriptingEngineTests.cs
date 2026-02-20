using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for Phase 9 Stream 4: Scripting Engine (9.20).
/// Covers JS engine (Jint), Python engine, script library CRUD,
/// execution, approval workflow, security policy, execution logs,
/// and auth enforcement.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class ScriptingEngineTests
{
    private readonly HttpClient _adminClient;
    private readonly HttpClient _anonClient;
    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNameCaseInsensitive = true };

    public ScriptingEngineTests(GatekeeperWebApplicationFactory factory)
    {
        _adminClient = factory.CreateAdminClient();
        _anonClient = factory.CreateClient();
    }

    // ── JS Engine Tests (via /test endpoint — dry-run, no save) ────────

    [Fact]
    public async Task JsEngine_BasicEval_ReturnsResult()
    {
        var request = new
        {
            Language = "JavaScript",
            SourceCode = "__output = 2 + 3;",
            Context = (object?)null
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/scripts/test", request, TestJsonOptions.SnakeCase);

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("success").GetBoolean().Should().BeTrue();
        // Jint returns numeric output
        root.GetProperty("output").GetDouble().Should().Be(5);
    }

    [Fact]
    public async Task JsEngine_ContextInjection_ReadsUserData()
    {
        var request = new
        {
            Language = "JavaScript",
            SourceCode = "__output = context.user.name;",
            Context = new
            {
                User = new Dictionary<string, object> { ["name"] = "Alice" },
                Client = (Dictionary<string, object>?)null,
                Scopes = (List<string>?)null,
                Environment = (Dictionary<string, object>?)null,
                Parameters = (Dictionary<string, string>?)null
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/scripts/test", request, TestJsonOptions.SnakeCase);

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("success").GetBoolean().Should().BeTrue();
        root.GetProperty("output").GetString().Should().Be("Alice");
    }

    [Fact]
    public async Task JsEngine_BuiltInHelpers_WorkCorrectly()
    {
        var request = new
        {
            Language = "JavaScript",
            SourceCode = """
                log("hello");
                var encoded = base64Encode("test");
                var decoded = base64Decode(encoded);
                var hash = sha256("test");
                __output = { encoded: encoded, decoded: decoded, hash: hash };
                """,
            Context = (object?)null
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/scripts/test", request, TestJsonOptions.SnakeCase);

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("success").GetBoolean().Should().BeTrue();
        root.GetProperty("logs").EnumerateArray().First().GetString().Should().Be("hello");

        var output = root.GetProperty("output");
        output.GetProperty("encoded").GetString().Should().Be("dGVzdA==");
        output.GetProperty("decoded").GetString().Should().Be("test");
        output.GetProperty("hash").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task JsEngine_SyntaxError_ReturnsFailure()
    {
        var request = new
        {
            Language = "JavaScript",
            SourceCode = "var x = {{{;",
            Context = (object?)null
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/scripts/test", request, TestJsonOptions.SnakeCase);

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("success").GetBoolean().Should().BeFalse();
        root.GetProperty("error").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task JsEngine_UnsupportedLanguage_ReturnsBadRequest()
    {
        var request = new
        {
            Language = "Brainfuck",
            SourceCode = "+++.",
            Context = (object?)null
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/scripts/test", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── Python Engine Tests ────────────────────────────────────────────

    [Fact]
    public async Task PythonEngine_BasicEval_ReturnsResult()
    {
        var request = new
        {
            Language = "Python",
            SourceCode = "__output = 2 + 3",
            Context = (object?)null
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/scripts/test", request, TestJsonOptions.SnakeCase);

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("success").GetBoolean().Should().BeTrue();
        root.GetProperty("output").GetDouble().Should().Be(5);
    }

    [Fact]
    public async Task PythonEngine_ContextInjection_ReadsUserData()
    {
        var request = new
        {
            Language = "Python",
            SourceCode = "__output = context['user']['name']",
            Context = new
            {
                User = new Dictionary<string, object> { ["name"] = "Bob" },
                Client = (Dictionary<string, object>?)null,
                Scopes = (List<string>?)null,
                Environment = (Dictionary<string, object>?)null,
                Parameters = (Dictionary<string, string>?)null
            }
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/scripts/test", request, TestJsonOptions.SnakeCase);

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("success").GetBoolean().Should().BeTrue();
        root.GetProperty("output").GetString().Should().Be("Bob");
    }

    [Fact]
    public async Task PythonEngine_BlockedBuiltins_ReturnsError()
    {
        var request = new
        {
            Language = "Python",
            SourceCode = "import os\n__output = os.listdir('.')",
            Context = (object?)null
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/scripts/test", request, TestJsonOptions.SnakeCase);

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("success").GetBoolean().Should().BeFalse();
        root.GetProperty("error").GetString().Should().Contain("Blocked operation");
    }

    // ── Script Library CRUD ────────────────────────────────────────────

    [Fact]
    public async Task CreateScript_ReturnsCreated()
    {
        var request = BuildScriptRequest();

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/scripts", (object)request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("id").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("name").GetString().Should().Be(request.Name);
        root.GetProperty("language").GetString().Should().Be("JavaScript");
        root.GetProperty("is_active").GetBoolean().Should().BeTrue();
        root.GetProperty("approval_status").GetString().Should().Be("Approved");
    }

    [Fact]
    public async Task ListScripts_ReturnsCreatedScript()
    {
        var request = BuildScriptRequest();
        await _adminClient.PostAsJsonAsync("/api/v1/admin/scripts", (object)request, TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/scripts");

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.EnumerateArray()
            .Select(e => e.GetProperty("name").GetString()!)
            .Should().Contain(request.Name);
    }

    [Fact]
    public async Task GetScript_ReturnsFullDetails()
    {
        string id = await CreateScriptAndGetIdAsync();

        HttpResponseMessage response = await _adminClient.GetAsync($"/api/v1/admin/scripts/{id}");

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("id").GetString().Should().Be(id);
        root.GetProperty("source_code").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task UpdateScript_ChangesName()
    {
        string id = await CreateScriptAndGetIdAsync();

        string newName = $"Updated_{Guid.NewGuid():N}";
        var update = new
        {
            Name = newName,
            Description = "Updated description",
            Language = "JavaScript",
            SourceCode = "__output = 42;",
            IsActive = true,
            MaxExecutionMs = 5000,
            MaxMemoryMb = 16,
            AllowedModulesJson = "[]"
        };

        HttpResponseMessage response = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/scripts/{id}", update, TestJsonOptions.SnakeCase);

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("name").GetString().Should().Be(newName);
    }

    [Fact]
    public async Task DeleteScript_ReturnsNoContent()
    {
        string id = await CreateScriptAndGetIdAsync();

        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/scripts/{id}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify it's gone
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/scripts/{id}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task GetScript_NonExistent_ReturnsNotFound()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/scripts/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Script Execution ───────────────────────────────────────────────

    [Fact]
    public async Task ExecuteScript_SavedScript_ReturnsResult()
    {
        string id = await CreateScriptAndGetIdAsync("__output = 'hello from saved script';");

        var context = new
        {
            User = (Dictionary<string, object>?)null,
            Client = (Dictionary<string, object>?)null,
            Scopes = (List<string>?)null,
            Environment = (Dictionary<string, object>?)null,
            Parameters = (Dictionary<string, string>?)null
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/scripts/{id}/execute", context, TestJsonOptions.SnakeCase);

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("success").GetBoolean().Should().BeTrue();
        root.GetProperty("output").GetString().Should().Be("hello from saved script");
    }

    // ── Execution Logs ─────────────────────────────────────────────────

    [Fact]
    public async Task ExecutionLogs_RecordedAfterExecution()
    {
        string id = await CreateScriptAndGetIdAsync("__output = 1;");

        // Execute once
        await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/scripts/{id}/execute",
            new { }, TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/scripts/{id}/logs");

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);

        JsonElement firstLog = doc.RootElement[0];
        firstLog.GetProperty("success").GetBoolean().Should().BeTrue();
        firstLog.GetProperty("duration_ms").GetInt32().Should().BeGreaterThanOrEqualTo(0);
    }

    // ── Security Policy ────────────────────────────────────────────────

    [Fact]
    public async Task SecurityPolicy_CreateAndRetrieve()
    {
        var policyRequest = new
        {
            MaxExecutionMs = 10000,
            MaxMemoryMb = 32,
            AllowedModulesJson = "[\"crypto\"]",
            DeniedOperationsJson = "[\"eval\"]",
            RequireApproval = false,
            SignatureRequired = false
        };

        HttpResponseMessage saveResponse = await _adminClient.PutAsJsonAsync(
            "/api/v1/admin/scripts/security-policy", policyRequest, TestJsonOptions.SnakeCase);

        saveResponse.EnsureSuccessStatusCode();

        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            "/api/v1/admin/scripts/security-policy");

        getResponse.EnsureSuccessStatusCode();

        string json = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("max_execution_ms").GetInt32().Should().Be(10000);
        root.GetProperty("max_memory_mb").GetInt32().Should().Be(32);
        root.GetProperty("require_approval").GetBoolean().Should().BeFalse();
    }

    // ── Approval Workflow ──────────────────────────────────────────────

    [Fact]
    public async Task ApprovalWorkflow_RequireApproval_ScriptPendingUntilApproved()
    {
        // Enable approval requirement
        await _adminClient.PutAsJsonAsync(
            "/api/v1/admin/scripts/security-policy",
            new
            {
                MaxExecutionMs = 5000,
                MaxMemoryMb = 16,
                RequireApproval = true,
                SignatureRequired = false
            }, TestJsonOptions.SnakeCase);

        // Create script — should be Pending
        var request = BuildScriptRequest("__output = 'pending script';");
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/scripts", (object)request, TestJsonOptions.SnakeCase);

        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        string createJson = await createResponse.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createJson);
        string id = createDoc.RootElement.GetProperty("id").GetString()!;
        createDoc.RootElement.GetProperty("approval_status").GetString().Should().Be("Pending");

        // Execute should fail (not approved)
        HttpResponseMessage execResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/scripts/{id}/execute", new { }, TestJsonOptions.SnakeCase);

        execResponse.EnsureSuccessStatusCode();
        string execJson = await execResponse.Content.ReadAsStringAsync();
        using JsonDocument execDoc = JsonDocument.Parse(execJson);
        execDoc.RootElement.GetProperty("success").GetBoolean().Should().BeFalse();
        execDoc.RootElement.GetProperty("error").GetString().Should().Contain("approved");

        // Approve
        HttpResponseMessage approveResponse = await _adminClient.PostAsync(
            $"/api/v1/admin/scripts/{id}/approve", null);

        approveResponse.EnsureSuccessStatusCode();

        // Now execute should succeed
        HttpResponseMessage exec2Response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/scripts/{id}/execute", new { }, TestJsonOptions.SnakeCase);

        exec2Response.EnsureSuccessStatusCode();
        string exec2Json = await exec2Response.Content.ReadAsStringAsync();
        using JsonDocument exec2Doc = JsonDocument.Parse(exec2Json);
        exec2Doc.RootElement.GetProperty("success").GetBoolean().Should().BeTrue();

        // Cleanup: disable approval requirement for other tests
        await _adminClient.PutAsJsonAsync(
            "/api/v1/admin/scripts/security-policy",
            new
            {
                MaxExecutionMs = 5000,
                MaxMemoryMb = 16,
                RequireApproval = false,
                SignatureRequired = false
            }, TestJsonOptions.SnakeCase);
    }

    [Fact]
    public async Task RejectScript_SetsRejectedStatus()
    {
        // Enable approval requirement
        await _adminClient.PutAsJsonAsync(
            "/api/v1/admin/scripts/security-policy",
            new
            {
                MaxExecutionMs = 5000,
                MaxMemoryMb = 16,
                RequireApproval = true,
                SignatureRequired = false
            }, TestJsonOptions.SnakeCase);

        var request = BuildScriptRequest("__output = 'reject me';");
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/scripts", (object)request, TestJsonOptions.SnakeCase);

        string createJson = await createResponse.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createJson);
        string id = createDoc.RootElement.GetProperty("id").GetString()!;

        // Reject
        HttpResponseMessage rejectResponse = await _adminClient.PostAsync(
            $"/api/v1/admin/scripts/{id}/reject", null);

        rejectResponse.EnsureSuccessStatusCode();

        // Verify status is Rejected
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/scripts/{id}");

        string getJson = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument getDoc = JsonDocument.Parse(getJson);
        getDoc.RootElement.GetProperty("approval_status").GetString().Should().Be("Rejected");

        // Cleanup
        await _adminClient.PutAsJsonAsync(
            "/api/v1/admin/scripts/security-policy",
            new
            {
                MaxExecutionMs = 5000,
                MaxMemoryMb = 16,
                RequireApproval = false,
                SignatureRequired = false
            }, TestJsonOptions.SnakeCase);
    }

    // ── Auth Enforcement ───────────────────────────────────────────────

    [Fact]
    public async Task AnonymousAccess_Scripts_ReturnsUnauthorized()
    {
        HttpResponseMessage response = await _anonClient.GetAsync("/api/v1/admin/scripts");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task AnonymousAccess_TestScript_ReturnsForbiddenOrUnauthorized()
    {
        HttpResponseMessage response = await _anonClient.PostAsJsonAsync(
            "/api/v1/admin/scripts/test",
            new { Language = "JavaScript", SourceCode = "1+1" }, TestJsonOptions.SnakeCase);

        // POST requests may be rejected by CSRF middleware (403) before AdminApiKey (401)
        response.StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task AnonymousAccess_SecurityPolicy_ReturnsUnauthorized()
    {
        HttpResponseMessage response = await _anonClient.GetAsync(
            "/api/v1/admin/scripts/security-policy");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ── Helpers ─────────────────────────────────────────────────────────

    private static (string Name, object Request) BuildScriptRequestTuple(string sourceCode = "__output = 42;")
    {
        string name = $"TestScript_{Guid.NewGuid():N}";
        return (name, new
        {
            Name = name,
            Description = "Test script",
            Language = "JavaScript",
            SourceCode = sourceCode,
            IsActive = true,
            MaxExecutionMs = 5000,
            MaxMemoryMb = 16,
            AllowedModulesJson = "[]"
        });
    }

    private static dynamic BuildScriptRequest(string sourceCode = "__output = 42;")
    {
        string name = $"TestScript_{Guid.NewGuid():N}";
        return new SaveScriptRequestHelper
        {
            Name = name,
            Description = "Test script",
            Language = "JavaScript",
            SourceCode = sourceCode,
            IsActive = true,
            MaxExecutionMs = 5000,
            MaxMemoryMb = 16,
            AllowedModulesJson = "[]"
        };
    }

    private async Task<string> CreateScriptAndGetIdAsync(string sourceCode = "__output = 42;")
    {
        var request = BuildScriptRequest(sourceCode);

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/scripts", (object)request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetString()!;
    }

    /// <summary>Helper class to build script requests with typed properties for JSON serialization.</summary>
    private sealed class SaveScriptRequestHelper
    {
        public string Name { get; set; } = "";
        public string? Description { get; set; }
        public string Language { get; set; } = "JavaScript";
        public string SourceCode { get; set; } = "";
        public bool IsActive { get; set; } = true;
        public int MaxExecutionMs { get; set; } = 5000;
        public int MaxMemoryMb { get; set; } = 16;
        public string? AllowedModulesJson { get; set; } = "[]";
    }
}
