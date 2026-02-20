using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for Phase 9 Stream 1: Visual Flow Designer.
/// Covers flow graph designer (9.02), flow versioning (9.03),
/// flow templates (9.04), and auth enforcement.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class FlowDesignerTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _unauthClient;

    public FlowDesignerTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _unauthClient = factory.CreateClient();
    }

    // ── Helpers ─────────────────────────────────────────────────────

    /// <summary>
    /// Creates a new auth flow and returns its ID.
    /// </summary>
    private async Task<string> CreateFlowAsync(string? nameSuffix = null)
    {
        string name = "Test Flow " + (nameSuffix ?? Guid.NewGuid().ToString()[..8]);
        var request = new { Name = name, IsActive = true };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/auth-flows", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().BeOneOf(HttpStatusCode.Created, HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        string flowId = doc.RootElement.GetProperty("id").GetString()!;
        flowId.Should().NotBeNullOrEmpty();
        return flowId;
    }

    /// <summary>
    /// Builds a valid graph with Start -> Step(PasswordVerify) -> End nodes and edges.
    /// Returns the anonymous object suitable for PUT /graph.
    /// </summary>
    private static object BuildValidGraph()
    {
        Guid startId = Guid.NewGuid();
        Guid stepId = Guid.NewGuid();
        Guid endId = Guid.NewGuid();

        return new
        {
            Nodes = new[]
            {
                new { Id = startId, NodeType = "Start", Label = "Start", PositionX = 0.0, PositionY = 0.0, StepType = (string?)null },
                new { Id = stepId, NodeType = "Step", Label = "Password Verify", PositionX = 200.0, PositionY = 0.0, StepType = (string?)"PasswordVerify" },
                new { Id = endId, NodeType = "End", Label = "End", PositionX = 400.0, PositionY = 0.0, StepType = (string?)null }
            },
            Edges = new[]
            {
                new { SourceNodeId = startId, TargetNodeId = stepId },
                new { SourceNodeId = stepId, TargetNodeId = endId }
            }
        };
    }

    /// <summary>
    /// Saves a valid graph to the given flow and returns the graph object.
    /// </summary>
    private async Task<object> SaveValidGraphAsync(string flowId)
    {
        object graph = BuildValidGraph();
        HttpResponseMessage response = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/flows/{flowId}/graph", graph, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.NoContent);
        return graph;
    }

    // ══════════════════════════════════════════════════════════════════
    // ── Graph Designer Tests (9.02) ──────────────────────────────────
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task FlowGraph_GetGraph_EmptyByDefault()
    {
        string flowId = await CreateFlowAsync();

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/flows/{flowId}/graph");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("nodes").GetArrayLength().Should().Be(0);
        root.GetProperty("edges").GetArrayLength().Should().Be(0);
    }

    [Fact]
    public async Task FlowGraph_SaveAndGet_RoundTrip()
    {
        string flowId = await CreateFlowAsync();

        // Save graph with Start -> PasswordVerify -> End
        await SaveValidGraphAsync(flowId);

        // Retrieve and verify
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/flows/{flowId}/graph");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("nodes").GetArrayLength().Should().Be(3);
        root.GetProperty("edges").GetArrayLength().Should().Be(2);
    }

    [Fact]
    public async Task FlowGraph_Validate_NoNodes_ReturnsErrors()
    {
        string flowId = await CreateFlowAsync();

        HttpResponseMessage response = await _adminClient.PostAsync(
            $"/api/v1/admin/flows/{flowId}/graph/validate", null);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("is_valid").GetBoolean().Should().BeFalse();
        root.GetProperty("errors").GetArrayLength().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task FlowGraph_Validate_MissingStart_ReturnsError()
    {
        string flowId = await CreateFlowAsync();

        // Save a graph with only an End node (no Start)
        Guid endId = Guid.NewGuid();
        var graph = new
        {
            Nodes = new[]
            {
                new { Id = endId, NodeType = "End", Label = "End", PositionX = 0.0, PositionY = 0.0, StepType = (string?)null }
            },
            Edges = Array.Empty<object>()
        };

        await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/flows/{flowId}/graph", graph, TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _adminClient.PostAsync(
            $"/api/v1/admin/flows/{flowId}/graph/validate", null);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("is_valid").GetBoolean().Should().BeFalse();

        // Should contain an error about missing Start node
        string errorsJson = root.GetProperty("errors").ToString();
        errorsJson.Should().ContainEquivalentOf("start");
    }

    [Fact]
    public async Task FlowGraph_Validate_ValidGraph_IsValid()
    {
        string flowId = await CreateFlowAsync();

        // Save a valid Start -> Step(PasswordVerify) -> End graph
        await SaveValidGraphAsync(flowId);

        HttpResponseMessage response = await _adminClient.PostAsync(
            $"/api/v1/admin/flows/{flowId}/graph/validate", null);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("is_valid").GetBoolean().Should().BeTrue();
        root.GetProperty("errors").GetArrayLength().Should().Be(0);
    }

    [Fact]
    public async Task FlowGraph_Validate_Cycle_ReturnsError()
    {
        string flowId = await CreateFlowAsync();

        // Create a graph with a cycle: A -> B -> A
        Guid startId = Guid.NewGuid();
        Guid nodeA = Guid.NewGuid();
        Guid nodeB = Guid.NewGuid();
        var graph = new
        {
            Nodes = new[]
            {
                new { Id = startId, NodeType = "Start", Label = "Start", PositionX = 0.0, PositionY = 0.0, StepType = (string?)null },
                new { Id = nodeA, NodeType = "Step", Label = "Step A", PositionX = 200.0, PositionY = 0.0, StepType = (string?)"PasswordVerify" },
                new { Id = nodeB, NodeType = "Step", Label = "Step B", PositionX = 400.0, PositionY = 0.0, StepType = (string?)"MfaChallenge" }
            },
            Edges = new[]
            {
                new { SourceNodeId = startId, TargetNodeId = nodeA },
                new { SourceNodeId = nodeA, TargetNodeId = nodeB },
                new { SourceNodeId = nodeB, TargetNodeId = nodeA } // cycle
            }
        };

        await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/flows/{flowId}/graph", graph, TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _adminClient.PostAsync(
            $"/api/v1/admin/flows/{flowId}/graph/validate", null);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("is_valid").GetBoolean().Should().BeFalse();

        string errorsJson = root.GetProperty("errors").ToString();
        errorsJson.Should().ContainEquivalentOf("cycle");
    }

    [Fact]
    public async Task FlowGraph_Validate_UnreachableNode_ReturnsError()
    {
        string flowId = await CreateFlowAsync();

        // Create a graph with an unreachable node (disconnected from Start)
        Guid startId = Guid.NewGuid();
        Guid stepId = Guid.NewGuid();
        Guid endId = Guid.NewGuid();
        Guid orphanId = Guid.NewGuid();
        var graph = new
        {
            Nodes = new[]
            {
                new { Id = startId, NodeType = "Start", Label = "Start", PositionX = 0.0, PositionY = 0.0, StepType = (string?)null },
                new { Id = stepId, NodeType = "Step", Label = "Step", PositionX = 200.0, PositionY = 0.0, StepType = (string?)"PasswordVerify" },
                new { Id = endId, NodeType = "End", Label = "End", PositionX = 400.0, PositionY = 0.0, StepType = (string?)null },
                new { Id = orphanId, NodeType = "Step", Label = "Orphan", PositionX = 200.0, PositionY = 200.0, StepType = (string?)"MfaChallenge" }
            },
            Edges = new[]
            {
                new { SourceNodeId = startId, TargetNodeId = stepId },
                new { SourceNodeId = stepId, TargetNodeId = endId }
                // orphanId is not connected by any edge
            }
        };

        await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/flows/{flowId}/graph", graph, TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _adminClient.PostAsync(
            $"/api/v1/admin/flows/{flowId}/graph/validate", null);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("is_valid").GetBoolean().Should().BeFalse();

        string errorsJson = root.GetProperty("errors").ToString();
        errorsJson.Should().ContainEquivalentOf("unreachable");
    }

    [Fact]
    public async Task FlowGraph_Compile_StepNodesBecomeSteps()
    {
        string flowId = await CreateFlowAsync();

        // Save a valid graph
        await SaveValidGraphAsync(flowId);

        HttpResponseMessage response = await _adminClient.PostAsync(
            $"/api/v1/admin/flows/{flowId}/graph/compile", null);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        // Compiled steps should contain at least the Step node (PasswordVerify)
        root.GetProperty("steps").GetArrayLength().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task FlowGraph_Compile_EmptyGraph_EmptySteps()
    {
        string flowId = await CreateFlowAsync();

        // No graph saved — compile empty
        HttpResponseMessage response = await _adminClient.PostAsync(
            $"/api/v1/admin/flows/{flowId}/graph/compile", null);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("steps").GetArrayLength().Should().Be(0);
    }

    // ══════════════════════════════════════════════════════════════════
    // ── Versioning Tests (9.03) ──────────────────────────────────────
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task FlowVersions_ListEmpty()
    {
        string flowId = await CreateFlowAsync();

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/flows/{flowId}/versions");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetArrayLength().Should().Be(0);
    }

    [Fact]
    public async Task FlowVersions_CreateAndList()
    {
        string flowId = await CreateFlowAsync();

        // Save a graph so there is something to version
        await SaveValidGraphAsync(flowId);

        // Create a version
        var versionRequest = new { CreatedBy = "test-admin", ChangeDescription = "initial" };
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/flows/{flowId}/versions", versionRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        // List versions
        HttpResponseMessage listResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/flows/{flowId}/versions");
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await listResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);
    }

    [Fact]
    public async Task FlowVersions_GetVersionDetail()
    {
        string flowId = await CreateFlowAsync();
        await SaveValidGraphAsync(flowId);

        // Create a version
        var versionRequest = new { CreatedBy = "test-admin", ChangeDescription = "detail test" };
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/flows/{flowId}/versions", versionRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        string createJson = await createResponse.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createJson);
        string versionId = createDoc.RootElement.GetProperty("id").GetString()!;

        // Get version detail
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/flows/{flowId}/versions/{versionId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("id").GetString().Should().Be(versionId);
        root.GetProperty("change_description").GetString().Should().Be("detail test");
        root.GetProperty("created_by").GetString().Should().Be("test-admin");
    }

    [Fact]
    public async Task FlowVersions_Rollback_RestoresSteps()
    {
        string flowId = await CreateFlowAsync();

        // Save initial graph and create version 1
        await SaveValidGraphAsync(flowId);
        var v1Request = new { CreatedBy = "test-admin", ChangeDescription = "version 1" };
        HttpResponseMessage v1Response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/flows/{flowId}/versions", v1Request, TestJsonOptions.SnakeCase);
        v1Response.StatusCode.Should().Be(HttpStatusCode.Created);

        string v1Json = await v1Response.Content.ReadAsStringAsync();
        using JsonDocument v1Doc = JsonDocument.Parse(v1Json);
        string versionId = v1Doc.RootElement.GetProperty("id").GetString()!;

        // Modify the graph (add an extra node)
        Guid startId = Guid.NewGuid();
        Guid step1Id = Guid.NewGuid();
        Guid step2Id = Guid.NewGuid();
        Guid endId = Guid.NewGuid();
        var modifiedGraph = new
        {
            Nodes = new[]
            {
                new { Id = startId, NodeType = "Start", Label = "Start", PositionX = 0.0, PositionY = 0.0, StepType = (string?)null },
                new { Id = step1Id, NodeType = "Step", Label = "Step 1", PositionX = 200.0, PositionY = 0.0, StepType = (string?)"PasswordVerify" },
                new { Id = step2Id, NodeType = "Step", Label = "Step 2", PositionX = 300.0, PositionY = 0.0, StepType = (string?)"MfaChallenge" },
                new { Id = endId, NodeType = "End", Label = "End", PositionX = 400.0, PositionY = 0.0, StepType = (string?)null }
            },
            Edges = new[]
            {
                new { SourceNodeId = startId, TargetNodeId = step1Id },
                new { SourceNodeId = step1Id, TargetNodeId = step2Id },
                new { SourceNodeId = step2Id, TargetNodeId = endId }
            }
        };

        await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/flows/{flowId}/graph", modifiedGraph, TestJsonOptions.SnakeCase);

        // Rollback to version 1
        var rollbackRequest = new { RolledBackBy = "test-admin" };
        HttpResponseMessage rollbackResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/flows/{flowId}/versions/{versionId}/rollback", rollbackRequest, TestJsonOptions.SnakeCase);
        rollbackResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Verify the rollback created a new version entry
        HttpResponseMessage listResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/flows/{flowId}/versions");
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string listJson = await listResponse.Content.ReadAsStringAsync();
        using JsonDocument listDoc = JsonDocument.Parse(listJson);

        // Should have at least 2 versions: the original + the rollback
        listDoc.RootElement.GetArrayLength().Should().BeGreaterThanOrEqualTo(2);
    }

    [Fact]
    public async Task FlowVersions_Diff_DetectsChanges()
    {
        string flowId = await CreateFlowAsync();

        // Create version 1
        await SaveValidGraphAsync(flowId);
        var v1Request = new { CreatedBy = "test-admin", ChangeDescription = "version 1" };
        HttpResponseMessage v1Response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/flows/{flowId}/versions", v1Request, TestJsonOptions.SnakeCase);
        v1Response.StatusCode.Should().Be(HttpStatusCode.Created);

        string v1Json = await v1Response.Content.ReadAsStringAsync();
        using JsonDocument v1Doc = JsonDocument.Parse(v1Json);
        int v1Number = v1Doc.RootElement.GetProperty("version_number").GetInt32();

        // Modify graph and create version 2
        Guid startId = Guid.NewGuid();
        Guid step1Id = Guid.NewGuid();
        Guid step2Id = Guid.NewGuid();
        Guid endId = Guid.NewGuid();
        var modifiedGraph = new
        {
            Nodes = new[]
            {
                new { Id = startId, NodeType = "Start", Label = "Start", PositionX = 0.0, PositionY = 0.0, StepType = (string?)null },
                new { Id = step1Id, NodeType = "Step", Label = "Step 1", PositionX = 200.0, PositionY = 0.0, StepType = (string?)"PasswordVerify" },
                new { Id = step2Id, NodeType = "Step", Label = "Step 2", PositionX = 300.0, PositionY = 0.0, StepType = (string?)"MfaChallenge" },
                new { Id = endId, NodeType = "End", Label = "End", PositionX = 400.0, PositionY = 0.0, StepType = (string?)null }
            },
            Edges = new[]
            {
                new { SourceNodeId = startId, TargetNodeId = step1Id },
                new { SourceNodeId = step1Id, TargetNodeId = step2Id },
                new { SourceNodeId = step2Id, TargetNodeId = endId }
            }
        };

        await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/flows/{flowId}/graph", modifiedGraph, TestJsonOptions.SnakeCase);

        var v2Request = new { CreatedBy = "test-admin", ChangeDescription = "version 2" };
        HttpResponseMessage v2Response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/flows/{flowId}/versions", v2Request, TestJsonOptions.SnakeCase);
        v2Response.StatusCode.Should().Be(HttpStatusCode.Created);

        string v2Json = await v2Response.Content.ReadAsStringAsync();
        using JsonDocument v2Doc = JsonDocument.Parse(v2Json);
        int v2Number = v2Doc.RootElement.GetProperty("version_number").GetInt32();

        // Get diff
        HttpResponseMessage diffResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/flows/{flowId}/versions/diff?from={v1Number}&to={v2Number}");
        diffResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string diffJson = await diffResponse.Content.ReadAsStringAsync();
        using JsonDocument diffDoc = JsonDocument.Parse(diffJson);
        JsonElement diffRoot = diffDoc.RootElement;

        // Diff should indicate graph changes exist (different node sets)
        diffRoot.GetProperty("graph_changed").GetBoolean().Should().BeTrue();
    }

    // ══════════════════════════════════════════════════════════════════
    // ── Template Tests (9.04) ────────────────────────────────────────
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task FlowTemplates_ListTemplates()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/flow-templates");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        // Should return an array (possibly empty or with built-in templates)
        doc.RootElement.ValueKind.Should().Be(JsonValueKind.Array);
    }

    [Fact]
    public async Task FlowTemplates_CreateAndGet()
    {
        string templateName = $"Test Template {Guid.NewGuid().ToString()[..8]}";
        var request = new
        {
            Name = templateName,
            Description = "A test template for integration tests",
            Category = "authentication",
            StepsJson = "[]"
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/flow-templates", request, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        string createJson = await createResponse.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createJson);
        string templateId = createDoc.RootElement.GetProperty("id").GetString()!;
        createDoc.RootElement.GetProperty("name").GetString().Should().Be(templateName);
        createDoc.RootElement.GetProperty("category").GetString().Should().Be("authentication");

        // Get template by ID
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/flow-templates/{templateId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string getJson = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument getDoc = JsonDocument.Parse(getJson);
        getDoc.RootElement.GetProperty("name").GetString().Should().Be(templateName);
    }

    [Fact]
    public async Task FlowTemplates_DeleteTemplate()
    {
        string templateName = $"Delete Template {Guid.NewGuid().ToString()[..8]}";
        var request = new
        {
            Name = templateName,
            Description = "Template to be deleted",
            Category = "test",
            StepsJson = "[]"
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/flow-templates", request, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        string createJson = await createResponse.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createJson);
        string templateId = createDoc.RootElement.GetProperty("id").GetString()!;

        // Delete
        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/flow-templates/{templateId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify deleted
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/flow-templates/{templateId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task FlowTemplates_InstantiateCreatesFlow()
    {
        // Create a template
        var templateRequest = new
        {
            Name = $"Instantiate Template {Guid.NewGuid().ToString()[..8]}",
            Description = "Template for instantiation test",
            Category = "login",
            StepsJson = "[{\"step_type\":\"PasswordVerify\",\"order\":1}]"
        };

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/flow-templates", templateRequest, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        string createJson = await createResponse.Content.ReadAsStringAsync();
        using JsonDocument createDoc = JsonDocument.Parse(createJson);
        string templateId = createDoc.RootElement.GetProperty("id").GetString()!;

        // Instantiate template into a new flow
        var instantiateRequest = new { FlowName = "Instantiated Flow" };
        HttpResponseMessage instantiateResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/flow-templates/{templateId}/instantiate", instantiateRequest, TestJsonOptions.SnakeCase);
        instantiateResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        string instJson = await instantiateResponse.Content.ReadAsStringAsync();
        using JsonDocument instDoc = JsonDocument.Parse(instJson);
        JsonElement instRoot = instDoc.RootElement;

        instRoot.GetProperty("id").GetString().Should().NotBeNullOrEmpty();
        instRoot.GetProperty("name").GetString().Should().Be("Instantiated Flow");
    }

    [Fact]
    public async Task FlowTemplates_ExportImport_RoundTrip()
    {
        // Create a flow with a graph to export
        string flowId = await CreateFlowAsync("export-test");
        await SaveValidGraphAsync(flowId);

        // Export the flow as a template
        HttpResponseMessage exportResponse = await _adminClient.PostAsync(
            $"/api/v1/admin/flow-templates/export/{flowId}", null);
        exportResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string exportJson = await exportResponse.Content.ReadAsStringAsync();
        exportJson.Should().NotBeNullOrEmpty();

        // Import the exported flow
        var importRequest = new { ExportJson = exportJson };
        HttpResponseMessage importResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/flow-templates/import", importRequest, TestJsonOptions.SnakeCase);
        importResponse.StatusCode.Should().BeOneOf(
            HttpStatusCode.OK, HttpStatusCode.Created);

        string importJson = await importResponse.Content.ReadAsStringAsync();
        using JsonDocument importDoc = JsonDocument.Parse(importJson);

        importDoc.RootElement.GetProperty("id").GetString().Should().NotBeNullOrEmpty();
    }

    // ══════════════════════════════════════════════════════════════════
    // ── Auth Enforcement Tests ───────────────────────────────────────
    // ══════════════════════════════════════════════════════════════════

    [Fact]
    public async Task FlowGraph_WithoutAuth_Returns401()
    {
        Guid fakeFlowId = Guid.NewGuid();

        HttpResponseMessage getResponse = await _unauthClient.GetAsync(
            $"/api/v1/admin/flows/{fakeFlowId}/graph");
        getResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        HttpResponseMessage validateResponse = await _unauthClient.PostAsync(
            $"/api/v1/admin/flows/{fakeFlowId}/graph/validate", null);
        validateResponse.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);

        HttpResponseMessage compileResponse = await _unauthClient.PostAsync(
            $"/api/v1/admin/flows/{fakeFlowId}/graph/compile", null);
        compileResponse.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task FlowVersions_WithoutAuth_Returns401()
    {
        Guid fakeFlowId = Guid.NewGuid();
        Guid fakeVersionId = Guid.NewGuid();

        HttpResponseMessage listResponse = await _unauthClient.GetAsync(
            $"/api/v1/admin/flows/{fakeFlowId}/versions");
        listResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        HttpResponseMessage createResponse = await _unauthClient.PostAsJsonAsync(
            $"/api/v1/admin/flows/{fakeFlowId}/versions",
            new { CreatedBy = "test", ChangeDescription = "test" }, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);

        HttpResponseMessage rollbackResponse = await _unauthClient.PostAsJsonAsync(
            $"/api/v1/admin/flows/{fakeFlowId}/versions/{fakeVersionId}/rollback",
            new { RolledBackBy = "test" }, TestJsonOptions.SnakeCase);
        rollbackResponse.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task FlowTemplates_WithoutAuth_Returns401()
    {
        HttpResponseMessage listResponse = await _unauthClient.GetAsync(
            "/api/v1/admin/flow-templates");
        listResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        HttpResponseMessage createResponse = await _unauthClient.PostAsJsonAsync(
            "/api/v1/admin/flow-templates",
            new { Name = "test", Description = "test", Category = "test", StepsJson = "[]" }, TestJsonOptions.SnakeCase);
        createResponse.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);

        HttpResponseMessage deleteResponse = await _unauthClient.DeleteAsync(
            $"/api/v1/admin/flow-templates/{Guid.NewGuid()}");
        deleteResponse.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }
}
