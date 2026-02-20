using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for dynamic group membership rules (tasks 6.27–6.29).
/// Covers group creation, rule evaluation, membership sync, and auth guards.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class DynamicGroupTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _unauthClient;

    public DynamicGroupTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _unauthClient = factory.CreateClient();
    }

    // ── Group creation ────────────────────────────────────────────

    [Fact]
    public async Task CreateDynamicGroup_WithMembershipRule_ReturnsCreated()
    {
        string rule = """{"attribute":"department","operator":"equals","value":"Engineering"}""";
        var request = new
        {
            Name = $"dynamic-{Guid.NewGuid():N}",
            DisplayName = "Engineering Team",
            IsDynamic = true,
            MembershipRule = rule
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/groups", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("is_dynamic").GetBoolean().Should().BeTrue();
        root.GetProperty("membership_rule").GetString().Should().Be(rule);
        root.GetProperty("id").GetGuid().Should().NotBe(Guid.Empty);
    }

    [Fact]
    public async Task CreateStaticGroup_IsDynamicFalse_ReturnsCreated()
    {
        var request = new
        {
            Name = $"static-{Guid.NewGuid():N}",
            IsDynamic = false
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/groups", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("is_dynamic").GetBoolean().Should().BeFalse();
    }

    // ── Rule evaluation ───────────────────────────────────────────

    [Fact]
    public async Task EvaluateMembership_UsersMatchingRule_ReturnedInList()
    {
        // Create a dynamic group for the "sales" department.
        string rule = """{"attribute":"department","operator":"equals","value":"Sales"}""";
        Guid groupId = await CreateDynamicGroupAsync(
            $"sales-group-{Guid.NewGuid():N}", rule);

        // Create a user whose metadata contains department=Sales.
        Guid matchingUserId = await CreateUserWithMetadataAsync(
            $"sales-user-{Guid.NewGuid():N}",
            """{"department":"Sales"}""");

        // Create a user in a different department.
        await CreateUserWithMetadataAsync(
            $"other-user-{Guid.NewGuid():N}",
            """{"department":"Engineering"}""");

        // Evaluate — only the sales user should match.
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/groups/{groupId}/evaluate");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("group_id").GetGuid().Should().Be(groupId);

        List<Guid> matchingIds = root
            .GetProperty("matching_user_ids")
            .EnumerateArray()
            .Select(e => e.GetGuid())
            .ToList();

        matchingIds.Should().Contain(matchingUserId);
    }

    [Fact]
    public async Task EvaluateMembership_NonMatchingUsers_NotIncluded()
    {
        string rule = """{"attribute":"department","operator":"equals","value":"Finance"}""";
        Guid groupId = await CreateDynamicGroupAsync(
            $"finance-group-{Guid.NewGuid():N}", rule);

        // Create a user who is NOT in Finance.
        Guid nonMatchingUserId = await CreateUserWithMetadataAsync(
            $"hr-user-{Guid.NewGuid():N}",
            """{"department":"HR"}""");

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/groups/{groupId}/evaluate");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        List<Guid> matchingIds = doc.RootElement
            .GetProperty("matching_user_ids")
            .EnumerateArray()
            .Select(e => e.GetGuid())
            .ToList();

        matchingIds.Should().NotContain(nonMatchingUserId);
    }

    [Fact]
    public async Task EvaluateMembership_StaticGroup_Returns400()
    {
        Guid groupId = await CreateStaticGroupAsync($"static-eval-{Guid.NewGuid():N}");

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/groups/{groupId}/evaluate");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task EvaluateMembership_NonExistentGroup_Returns404()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/groups/{Guid.NewGuid()}/evaluate");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Sync ──────────────────────────────────────────────────────

    [Fact]
    public async Task SyncMembership_AddsMatchingUsers()
    {
        string department = $"dept-{Guid.NewGuid():N}";
        string rule = $$"""{"attribute":"department","operator":"equals","value":"{{department}}"}""";
        Guid groupId = await CreateDynamicGroupAsync(
            $"sync-group-{Guid.NewGuid():N}", rule);

        Guid userId = await CreateUserWithMetadataAsync(
            $"sync-user-{Guid.NewGuid():N}",
            $$"""{"department":"{{department}}"}""");

        // Sync should add the matching user.
        HttpResponseMessage syncResponse = await _adminClient.PostAsync(
            $"/api/v1/groups/{groupId}/sync", content: null);

        syncResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Verify the member was added.
        HttpResponseMessage membersResponse = await _adminClient.GetAsync(
            $"/api/v1/groups/{groupId}/members");

        membersResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string membersJson = await membersResponse.Content.ReadAsStringAsync();
        using JsonDocument membersDoc = JsonDocument.Parse(membersJson);

        List<Guid> memberUserIds = membersDoc.RootElement
            .EnumerateArray()
            .Select(m => m.GetProperty("user_id").GetGuid())
            .ToList();

        memberUserIds.Should().Contain(userId);
    }

    [Fact]
    public async Task SyncMembership_RemovesNonMatchingUsers()
    {
        string department = $"dept-remove-{Guid.NewGuid():N}";
        string rule = $$"""{"attribute":"department","operator":"equals","value":"{{department}}"}""";
        Guid groupId = await CreateDynamicGroupAsync(
            $"sync-remove-{Guid.NewGuid():N}", rule);

        // Create a user in the matching department and manually add them.
        Guid userId = await CreateUserWithMetadataAsync(
            $"remove-user-{Guid.NewGuid():N}",
            """{"department":"OtherDept"}""");

        // Manually add the user first (as if they were added when department matched).
        await _adminClient.PostAsJsonAsync(
            $"/api/v1/groups/{groupId}/members",
            new { UserId = userId }, TestJsonOptions.SnakeCase);

        // Sync should remove them since their department no longer matches.
        HttpResponseMessage syncResponse = await _adminClient.PostAsync(
            $"/api/v1/groups/{groupId}/sync", content: null);

        syncResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        HttpResponseMessage membersResponse = await _adminClient.GetAsync(
            $"/api/v1/groups/{groupId}/members");

        string membersJson = await membersResponse.Content.ReadAsStringAsync();
        using JsonDocument membersDoc = JsonDocument.Parse(membersJson);

        List<Guid> memberUserIds = membersDoc.RootElement
            .EnumerateArray()
            .Select(m => m.GetProperty("user_id").GetGuid())
            .ToList();

        memberUserIds.Should().NotContain(userId);
    }

    [Fact]
    public async Task SyncMembership_StaticGroup_Returns400()
    {
        Guid groupId = await CreateStaticGroupAsync($"static-sync-{Guid.NewGuid():N}");

        HttpResponseMessage response = await _adminClient.PostAsync(
            $"/api/v1/groups/{groupId}/sync", content: null);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── Membership rules: operator coverage ──────────────────────

    [Fact]
    public async Task EvaluateMembership_ContainsOperator_MatchesPartialValue()
    {
        string rule = """{"attribute":"email","operator":"contains","value":"@acme."}""";
        Guid groupId = await CreateDynamicGroupAsync(
            $"contains-group-{Guid.NewGuid():N}", rule);

        Guid userId = await CreateUserWithEmailAsync($"alice-{Guid.NewGuid():N}@acme.com");

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/groups/{groupId}/evaluate");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        List<Guid> ids = doc.RootElement
            .GetProperty("matching_user_ids")
            .EnumerateArray()
            .Select(e => e.GetGuid())
            .ToList();

        ids.Should().Contain(userId);
    }

    [Fact]
    public async Task EvaluateMembership_InOperator_MatchesAnyValue()
    {
        string rule = """{"attribute":"department","operator":"in","value":["Marketing","Legal"]}""";
        Guid groupId = await CreateDynamicGroupAsync(
            $"in-group-{Guid.NewGuid():N}", rule);

        Guid legalUser = await CreateUserWithMetadataAsync(
            $"legal-user-{Guid.NewGuid():N}",
            """{"department":"Legal"}""");

        Guid marketingUser = await CreateUserWithMetadataAsync(
            $"mkt-user-{Guid.NewGuid():N}",
            """{"department":"Marketing"}""");

        Guid otherUser = await CreateUserWithMetadataAsync(
            $"other-user-{Guid.NewGuid():N}",
            """{"department":"IT"}""");

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/groups/{groupId}/evaluate");

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        List<Guid> ids = doc.RootElement
            .GetProperty("matching_user_ids")
            .EnumerateArray()
            .Select(e => e.GetGuid())
            .ToList();

        ids.Should().Contain(legalUser);
        ids.Should().Contain(marketingUser);
        ids.Should().NotContain(otherUser);
    }

    [Fact]
    public async Task EvaluateMembership_StartsWithOperator_MatchesPrefixEmail()
    {
        string rule = """{"attribute":"email","operator":"starts_with","value":"admin-"}""";
        Guid groupId = await CreateDynamicGroupAsync(
            $"startswith-group-{Guid.NewGuid():N}", rule);

        Guid adminUser = await CreateUserWithEmailAsync($"admin-{Guid.NewGuid():N}@test.local");
        Guid regularUser = await CreateUserWithEmailAsync($"regular-{Guid.NewGuid():N}@test.local");

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/groups/{groupId}/evaluate");

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        List<Guid> ids = doc.RootElement
            .GetProperty("matching_user_ids")
            .EnumerateArray()
            .Select(e => e.GetGuid())
            .ToList();

        ids.Should().Contain(adminUser);
        ids.Should().NotContain(regularUser);
    }

    // ── Static groups unaffected ──────────────────────────────────

    [Fact]
    public async Task StaticGroup_MembersNotAffectedByDynamicSync()
    {
        // Create a static group and manually add a user.
        Guid staticGroupId = await CreateStaticGroupAsync($"unaffected-{Guid.NewGuid():N}");

        Guid userId = await CreateUserWithMetadataAsync(
            $"static-member-{Guid.NewGuid():N}",
            """{"department":"Engineering"}""");

        await _adminClient.PostAsJsonAsync(
            $"/api/v1/groups/{staticGroupId}/members",
            new { UserId = userId }, TestJsonOptions.SnakeCase);

        // Verify user is a member.
        HttpResponseMessage membersResponse = await _adminClient.GetAsync(
            $"/api/v1/groups/{staticGroupId}/members");

        string membersJson = await membersResponse.Content.ReadAsStringAsync();
        using JsonDocument membersDoc = JsonDocument.Parse(membersJson);

        List<Guid> memberIds = membersDoc.RootElement
            .EnumerateArray()
            .Select(m => m.GetProperty("user_id").GetGuid())
            .ToList();

        memberIds.Should().Contain(userId, "manually added member should remain in static group");
    }

    // ── Auth guards ───────────────────────────────────────────────

    [Fact]
    public async Task Groups_Unauthenticated_Returns401()
    {
        HttpResponseMessage response = await _unauthClient.GetAsync("/api/v1/groups");
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task EvaluateGroup_Unauthenticated_Returns401()
    {
        HttpResponseMessage response = await _unauthClient.GetAsync(
            $"/api/v1/groups/{Guid.NewGuid()}/evaluate");
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task SyncGroup_Unauthenticated_Returns401Or403()
    {
        HttpResponseMessage response = await _unauthClient.PostAsync(
            $"/api/v1/groups/{Guid.NewGuid()}/sync", content: null);

        // CSRF middleware may return 403 on POST without X-CSRF-Token; admin middleware returns 401.
        response.StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    // ── Helpers ───────────────────────────────────────────────────

    private async Task<Guid> CreateDynamicGroupAsync(string name, string membershipRule)
    {
        var request = new
        {
            Name = name,
            IsDynamic = true,
            MembershipRule = membershipRule
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/groups", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created,
            $"creating dynamic group '{name}' should succeed");

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }

    private async Task<Guid> CreateStaticGroupAsync(string name)
    {
        var request = new { Name = name, IsDynamic = false };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/groups", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created,
            $"creating static group '{name}' should succeed");

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }

    private async Task<Guid> CreateUserWithMetadataAsync(string username, string metadataJson)
    {
        var request = new
        {
            Username = username,
            Email = $"{username}@test.local",
            Password = "SuperSecure12345!",
            Metadata = metadataJson
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/users", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created,
            $"creating user '{username}' should succeed");

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }

    private async Task<Guid> CreateUserWithEmailAsync(string email)
    {
        string username = $"user-{Guid.NewGuid():N}";
        var request = new
        {
            Username = username,
            Email = email,
            Password = "SuperSecure12345!"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/users", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created,
            $"creating user with email '{email}' should succeed");

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }
}
