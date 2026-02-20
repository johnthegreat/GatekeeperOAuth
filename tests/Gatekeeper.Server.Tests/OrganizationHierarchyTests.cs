using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for hierarchical organization management and custom domain registration.
/// Covers ancestor/descendant traversal, moves, depth enforcement, circular reference prevention,
/// custom domain lifecycle, and auth guard behavior.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class OrganizationHierarchyTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _unauthClient;

    public OrganizationHierarchyTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _unauthClient = factory.CreateClient();
    }

    // ── Helpers ────────────────────────────────────────────────────────

    private async Task<string> CreateOrgAsync(string name, string? parentId = null)
    {
        var request = new
        {
            Name = name,
            Description = $"Test organization: {name}",
            Settings = (string?)null
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/organizations", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.Created,
            $"creating organization '{name}' should return 201");

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        string orgId = doc.RootElement.GetProperty("id").GetString()!;

        if (parentId is not null)
        {
            // Move the created org under the given parent
            var moveRequest = new { NewParentId = parentId };
            HttpResponseMessage moveResponse = await _adminClient.PostAsJsonAsync(
                $"/api/v1/organizations/{orgId}/move", moveRequest, TestJsonOptions.SnakeCase);
            moveResponse.StatusCode.Should().Be(HttpStatusCode.OK,
                $"moving '{name}' under parent '{parentId}' should return 200");
        }

        return orgId;
    }

    // ── Auth Guards ────────────────────────────────────────────────────

    [Fact]
    public async Task Ancestors_WithoutApiKey_Returns401()
    {
        HttpResponseMessage response = await _unauthClient.GetAsync(
            $"/api/v1/organizations/{Guid.NewGuid()}/ancestors");
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Descendants_WithoutApiKey_Returns401()
    {
        HttpResponseMessage response = await _unauthClient.GetAsync(
            $"/api/v1/organizations/{Guid.NewGuid()}/descendants");
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Move_WithoutApiKey_Returns401()
    {
        var moveRequest = new { NewParentId = (string?)null };
        HttpResponseMessage response = await _unauthClient.PostAsJsonAsync(
            $"/api/v1/organizations/{Guid.NewGuid()}/move", moveRequest, TestJsonOptions.SnakeCase);
        // CSRF middleware runs before AdminApiKeyMiddleware and returns 403 for POST
        // requests missing the X-CSRF-Token header on non-exempt admin paths.
        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task CustomDomains_WithoutApiKey_Returns401()
    {
        HttpResponseMessage response = await _unauthClient.GetAsync(
            $"/api/v1/admin/organizations/{Guid.NewGuid()}/domains");
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ── Ancestor Traversal ─────────────────────────────────────────────

    [Fact]
    public async Task GetAncestors_RootOrg_ReturnsEmptyList()
    {
        string rootId = await CreateOrgAsync($"Hierarchy-Root-{Guid.NewGuid():N}");

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/organizations/{rootId}/ancestors");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetArrayLength().Should().Be(0, "a root org has no ancestors");
    }

    [Fact]
    public async Task GetAncestors_ChildOrg_ReturnsParent()
    {
        string parentId = await CreateOrgAsync($"Parent-{Guid.NewGuid():N}");
        string childId = await CreateOrgAsync($"Child-{Guid.NewGuid():N}", parentId);

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/organizations/{childId}/ancestors");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;
        root.GetArrayLength().Should().Be(1, "one ancestor (the parent)");
        root[0].GetProperty("id").GetString().Should().Be(parentId);
    }

    [Fact]
    public async Task GetAncestors_ThreeLevel_ReturnsAncestorsInOrder()
    {
        string grandparentId = await CreateOrgAsync($"Grandparent-{Guid.NewGuid():N}");
        string parentId = await CreateOrgAsync($"Parent-{Guid.NewGuid():N}", grandparentId);
        string childId = await CreateOrgAsync($"Child-{Guid.NewGuid():N}", parentId);

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/organizations/{childId}/ancestors");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement ancestors = doc.RootElement;
        ancestors.GetArrayLength().Should().Be(2, "two ancestors: parent and grandparent");
        // First ancestor should be the immediate parent
        ancestors[0].GetProperty("id").GetString().Should().Be(parentId);
        ancestors[1].GetProperty("id").GetString().Should().Be(grandparentId);
    }

    [Fact]
    public async Task GetAncestors_NonExistentOrg_Returns404()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/organizations/{Guid.NewGuid()}/ancestors");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Descendant Traversal ───────────────────────────────────────────

    [Fact]
    public async Task GetDescendants_RootWithNoChildren_ReturnsEmptyList()
    {
        string rootId = await CreateOrgAsync($"Leaf-Root-{Guid.NewGuid():N}");

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/organizations/{rootId}/descendants");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetArrayLength().Should().Be(0, "no children");
    }

    [Fact]
    public async Task GetDescendants_ParentWithTwoChildren_ReturnsBothChildren()
    {
        string parentId = await CreateOrgAsync($"TreeParent-{Guid.NewGuid():N}");
        string child1Id = await CreateOrgAsync($"Child1-{Guid.NewGuid():N}", parentId);
        string child2Id = await CreateOrgAsync($"Child2-{Guid.NewGuid():N}", parentId);

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/organizations/{parentId}/descendants");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement descendants = doc.RootElement;
        descendants.GetArrayLength().Should().Be(2);
        List<string?> ids = descendants.EnumerateArray()
            .Select(e => e.GetProperty("id").GetString())
            .ToList();
        ids.Should().Contain(child1Id).And.Contain(child2Id);
    }

    [Fact]
    public async Task GetDescendants_MultiLevel_ReturnsAllDescendants()
    {
        string rootId = await CreateOrgAsync($"Root-{Guid.NewGuid():N}");
        string midId = await CreateOrgAsync($"Mid-{Guid.NewGuid():N}", rootId);
        string leafId = await CreateOrgAsync($"Leaf-{Guid.NewGuid():N}", midId);

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/organizations/{rootId}/descendants");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement descendants = doc.RootElement;
        descendants.GetArrayLength().Should().Be(2, "mid and leaf are both descendants of root");
        List<string?> ids = descendants.EnumerateArray()
            .Select(e => e.GetProperty("id").GetString())
            .ToList();
        ids.Should().Contain(midId).And.Contain(leafId);
    }

    // ── Move Organization ──────────────────────────────────────────────

    [Fact]
    public async Task MoveOrganization_ToNewParent_UpdatesParentId()
    {
        string parent1Id = await CreateOrgAsync($"Parent1-{Guid.NewGuid():N}");
        string parent2Id = await CreateOrgAsync($"Parent2-{Guid.NewGuid():N}");
        string childId = await CreateOrgAsync($"MovableChild-{Guid.NewGuid():N}", parent1Id);

        // Move child from parent1 to parent2
        var moveRequest = new { NewParentId = parent2Id };
        HttpResponseMessage moveResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/organizations/{childId}/move", moveRequest, TestJsonOptions.SnakeCase);
        moveResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await moveResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("parent_organization_id").GetString()
            .Should().Be(parent2Id, "parentOrganizationId should reflect the new parent");
    }

    [Fact]
    public async Task MoveOrganization_ToRoot_ClearsParentId()
    {
        string parentId = await CreateOrgAsync($"OriginalParent-{Guid.NewGuid():N}");
        string childId = await CreateOrgAsync($"ToPromote-{Guid.NewGuid():N}", parentId);

        // Promote to root by passing null newParentId
        var moveRequest = new { NewParentId = (string?)null };
        HttpResponseMessage moveResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/organizations/{childId}/move", moveRequest, TestJsonOptions.SnakeCase);
        moveResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await moveResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;
        // parentOrganizationId should be null or missing
        bool isNull = !root.TryGetProperty("parent_organization_id", out JsonElement parentProp)
            || parentProp.ValueKind == JsonValueKind.Null;
        isNull.Should().BeTrue("promoted org should have no parent");
    }

    [Fact]
    public async Task MoveOrganization_NonExistentOrg_Returns404()
    {
        var moveRequest = new { NewParentId = (string?)null };
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/organizations/{Guid.NewGuid()}/move", moveRequest, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Circular Reference Prevention ─────────────────────────────────

    [Fact]
    public async Task MoveOrganization_CreateCircularReference_Returns400()
    {
        string grandparentId = await CreateOrgAsync($"Circular-GP-{Guid.NewGuid():N}");
        string parentId = await CreateOrgAsync($"Circular-P-{Guid.NewGuid():N}", grandparentId);
        string childId = await CreateOrgAsync($"Circular-C-{Guid.NewGuid():N}", parentId);

        // Attempt to move grandparent under child (creates cycle)
        var moveRequest = new { NewParentId = childId };
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/organizations/{grandparentId}/move", moveRequest, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest,
            "moving an ancestor under its own descendant creates a circular reference");
    }

    [Fact]
    public async Task MoveOrganization_SelfAsParent_Returns400()
    {
        string orgId = await CreateOrgAsync($"Self-Ref-{Guid.NewGuid():N}");

        // Attempt to move org under itself
        var moveRequest = new { NewParentId = orgId };
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/organizations/{orgId}/move", moveRequest, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest,
            "an organization cannot be its own parent");
    }

    // ── Depth Enforcement ─────────────────────────────────────────────

    [Fact]
    public async Task MoveOrganization_ExceedsMaxDepth_Returns400()
    {
        // Default max depth is 5. Create a chain of depth 5 (root + 5 children = depth 5)
        // then try to add one more level (depth 6).
        string currentId = await CreateOrgAsync($"Depth-Root-{Guid.NewGuid():N}");
        for (int i = 0; i < 5; i++)
        {
            currentId = await CreateOrgAsync($"DepthLevel{i + 1}-{Guid.NewGuid():N}", currentId);
        }

        // At this point currentId is at depth 5 (at the max).
        // Attempting to attach another org below it should be rejected.
        string extraId = await CreateOrgAsync($"TooDeep-{Guid.NewGuid():N}");
        var moveRequest = new { NewParentId = currentId };
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/organizations/{extraId}/move", moveRequest, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest,
            "nesting beyond max depth should be rejected");
    }

    // ── Depth Query ────────────────────────────────────────────────────

    [Fact]
    public async Task GetDepth_RootOrg_ReturnsZero()
    {
        string rootId = await CreateOrgAsync($"DepthZero-{Guid.NewGuid():N}");

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/organizations/{rootId}/depth");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("depth").GetInt32().Should().Be(0);
    }

    [Fact]
    public async Task GetDepth_ChildAtDepthTwo_Returns2()
    {
        string rootId = await CreateOrgAsync($"DepthRoot-{Guid.NewGuid():N}");
        string midId = await CreateOrgAsync($"DepthMid-{Guid.NewGuid():N}", rootId);
        string leafId = await CreateOrgAsync($"DepthLeaf-{Guid.NewGuid():N}", midId);

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/organizations/{leafId}/depth");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("depth").GetInt32().Should().Be(2);
    }

    // ── Custom Domain Registration ─────────────────────────────────────

    [Fact]
    public async Task RegisterCustomDomain_Returns201WithVerificationToken()
    {
        string orgId = await CreateOrgAsync($"DomainOrg-{Guid.NewGuid():N}");
        string domain = $"login-{Guid.NewGuid():N}.example.com";

        var request = new { Domain = domain };
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/organizations/{orgId}/domains", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;
        root.GetProperty("domain").GetString().Should().Be(domain);
        root.GetProperty("is_verified").GetBoolean().Should().BeFalse("domain is not yet verified");
        root.GetProperty("verification_token").GetString().Should()
            .StartWith("gatekeeper-verify=", "token should use the expected prefix");
    }

    [Fact]
    public async Task RegisterCustomDomain_DuplicateDomain_Returns409()
    {
        string orgId = await CreateOrgAsync($"DupDomainOrg-{Guid.NewGuid():N}");
        string domain = $"dup-{Guid.NewGuid():N}.example.com";

        var request = new { Domain = domain };
        HttpResponseMessage first = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/organizations/{orgId}/domains", request, TestJsonOptions.SnakeCase);
        first.StatusCode.Should().Be(HttpStatusCode.Created);

        HttpResponseMessage second = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/organizations/{orgId}/domains", request, TestJsonOptions.SnakeCase);
        second.StatusCode.Should().Be(HttpStatusCode.Conflict,
            "registering the same domain twice should return 409");
    }

    [Fact]
    public async Task ListCustomDomains_ReturnsAllDomainsForOrg()
    {
        string orgId = await CreateOrgAsync($"ListDomainOrg-{Guid.NewGuid():N}");
        string domain1 = $"list1-{Guid.NewGuid():N}.example.com";
        string domain2 = $"list2-{Guid.NewGuid():N}.example.com";

        await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/organizations/{orgId}/domains", new { Domain = domain1 }, TestJsonOptions.SnakeCase);
        await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/organizations/{orgId}/domains", new { Domain = domain2 }, TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/organizations/{orgId}/domains");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetArrayLength().Should().BeGreaterThanOrEqualTo(2);
        List<string?> domains = doc.RootElement.EnumerateArray()
            .Select(e => e.GetProperty("domain").GetString())
            .ToList();
        domains.Should().Contain(domain1).And.Contain(domain2);
    }

    // ── Custom Domain Verification ─────────────────────────────────────

    [Fact]
    public async Task VerifyCustomDomain_Succeeds_IsVerifiedTrue()
    {
        string orgId = await CreateOrgAsync($"VerifyOrg-{Guid.NewGuid():N}");
        string domain = $"verify-{Guid.NewGuid():N}.example.com";

        // Register domain
        HttpResponseMessage registerResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/organizations/{orgId}/domains", new { Domain = domain }, TestJsonOptions.SnakeCase);
        registerResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        string registerJson = await registerResponse.Content.ReadAsStringAsync();
        using JsonDocument registerDoc = JsonDocument.Parse(registerJson);
        string domainId = registerDoc.RootElement.GetProperty("id").GetString()!;

        // Verify domain
        HttpResponseMessage verifyResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/organizations/{orgId}/domains/{domainId}/verify", new { }, TestJsonOptions.SnakeCase);
        verifyResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string verifyJson = await verifyResponse.Content.ReadAsStringAsync();
        using JsonDocument verifyDoc = JsonDocument.Parse(verifyJson);
        JsonElement result = verifyDoc.RootElement;
        result.GetProperty("is_verified").GetBoolean().Should().BeTrue();
        result.TryGetProperty("verified_at", out JsonElement verifiedAt).Should().BeTrue();
        verifiedAt.ValueKind.Should().NotBe(JsonValueKind.Null, "verifiedAt should be set");
    }

    [Fact]
    public async Task VerifyCustomDomain_AlreadyVerified_Returns200Idempotent()
    {
        string orgId = await CreateOrgAsync($"IdempVerifyOrg-{Guid.NewGuid():N}");
        string domain = $"idemp-{Guid.NewGuid():N}.example.com";

        HttpResponseMessage registerResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/organizations/{orgId}/domains", new { Domain = domain }, TestJsonOptions.SnakeCase);
        string registerJson = await registerResponse.Content.ReadAsStringAsync();
        using JsonDocument registerDoc = JsonDocument.Parse(registerJson);
        string domainId = registerDoc.RootElement.GetProperty("id").GetString()!;

        // Verify once
        await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/organizations/{orgId}/domains/{domainId}/verify", new { }, TestJsonOptions.SnakeCase);

        // Verify again — should be idempotent
        HttpResponseMessage secondVerify = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/organizations/{orgId}/domains/{domainId}/verify", new { }, TestJsonOptions.SnakeCase);
        secondVerify.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    // ── Custom Domain Deletion ─────────────────────────────────────────

    [Fact]
    public async Task DeleteCustomDomain_Returns204()
    {
        string orgId = await CreateOrgAsync($"DeleteDomainOrg-{Guid.NewGuid():N}");
        string domain = $"delete-{Guid.NewGuid():N}.example.com";

        HttpResponseMessage registerResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/organizations/{orgId}/domains", new { Domain = domain }, TestJsonOptions.SnakeCase);
        string registerJson = await registerResponse.Content.ReadAsStringAsync();
        using JsonDocument registerDoc = JsonDocument.Parse(registerJson);
        string domainId = registerDoc.RootElement.GetProperty("id").GetString()!;

        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/organizations/{orgId}/domains/{domainId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Confirm it is gone from the list
        HttpResponseMessage listResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/organizations/{orgId}/domains");
        string listJson = await listResponse.Content.ReadAsStringAsync();
        using JsonDocument listDoc = JsonDocument.Parse(listJson);
        List<string?> ids = listDoc.RootElement.EnumerateArray()
            .Select(e => e.GetProperty("id").GetString())
            .ToList();
        ids.Should().NotContain(domainId, "deleted domain should no longer appear");
    }

    [Fact]
    public async Task DeleteCustomDomain_NonExistent_Returns404()
    {
        string orgId = await CreateOrgAsync($"MissingDomainOrg-{Guid.NewGuid():N}");
        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/organizations/{orgId}/domains/{Guid.NewGuid()}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }
}
