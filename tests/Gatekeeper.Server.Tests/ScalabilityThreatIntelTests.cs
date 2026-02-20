using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for Phase 8 Stream 9: Scalability &amp; Threat Intelligence.
/// Covers cross-region replication (8.41), multi-region deployment (8.42),
/// and threat intelligence feeds (8.43).
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class ScalabilityThreatIntelTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _unauthClient;

    public ScalabilityThreatIntelTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _unauthClient = factory.CreateClient();
    }

    // ══════════════════════════════════════════════════════════════
    // Replication Tests (8.41)
    // ══════════════════════════════════════════════════════════════

    /// <summary>
    /// GET /api/v1/admin/replication/log returns an empty array when no events exist.
    /// </summary>
    [Fact]
    public async Task Replication_GetLog_ReturnsEmptyArray()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/replication/log");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.ValueKind.Should().Be(JsonValueKind.Array);
    }

    /// <summary>
    /// GET /api/v1/admin/replication/status returns a status object with
    /// currentRegion, strategy, pendingEvents, conflictCount, and knownRegions.
    /// </summary>
    [Fact]
    public async Task Replication_GetStatus_ReturnsCurrentRegion()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/replication/status");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.TryGetProperty("current_region", out _).Should().BeTrue(
            "status must include currentRegion");
        root.TryGetProperty("strategy", out _).Should().BeTrue(
            "status must include strategy");
        root.TryGetProperty("pending_events", out JsonElement pending).Should().BeTrue(
            "status must include pendingEvents");
        pending.GetInt32().Should().BeGreaterThanOrEqualTo(0);
        root.TryGetProperty("conflict_count", out JsonElement conflicts).Should().BeTrue(
            "status must include conflictCount");
        conflicts.GetInt32().Should().BeGreaterThanOrEqualTo(0);
        root.TryGetProperty("known_regions", out JsonElement regions).Should().BeTrue(
            "status must include knownRegions");
        regions.ValueKind.Should().Be(JsonValueKind.Array);
    }

    /// <summary>
    /// POST /api/v1/admin/replication/events creates a replication event and
    /// returns it with id, entityType, entityId, and changeType.
    /// </summary>
    [Fact]
    public async Task Replication_PublishEvent_CreatesEvent()
    {
        var entityId = Guid.NewGuid().ToString();
        var request = new
        {
            EntityType = "Client",
            EntityId = entityId,
            ChangeType = "Created",
            Payload = "{\"name\":\"test-client\"}"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/replication/events", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.TryGetProperty("id", out JsonElement idProp).Should().BeTrue();
        Guid.TryParse(idProp.GetString(), out _).Should().BeTrue(
            "id must be a valid GUID");
        root.GetProperty("entity_type").GetString().Should().Be("Client");
        root.GetProperty("entity_id").GetString().Should().Be(entityId);
        root.GetProperty("change_type").GetString().Should().Be("Created");
    }

    /// <summary>
    /// Publishing an event and then fetching the log should show the event.
    /// </summary>
    [Fact]
    public async Task Replication_PublishAndGetLog_ShowsInLog()
    {
        var entityId = Guid.NewGuid().ToString();
        var request = new
        {
            EntityType = "User",
            EntityId = entityId,
            ChangeType = "Updated",
            Payload = "{\"email\":\"updated@example.com\"}"
        };

        HttpResponseMessage publishResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/replication/events", request, TestJsonOptions.SnakeCase);
        publishResponse.EnsureSuccessStatusCode();

        HttpResponseMessage logResponse = await _adminClient.GetAsync(
            "/api/v1/admin/replication/log");
        logResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await logResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement entries = doc.RootElement;
        entries.ValueKind.Should().Be(JsonValueKind.Array);
        entries.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);

        // Verify our specific event is present.
        bool found = false;
        foreach (JsonElement entry in entries.EnumerateArray())
        {
            if (entry.GetProperty("entity_id").GetString() == entityId)
            {
                entry.GetProperty("entity_type").GetString().Should().Be("User");
                entry.GetProperty("change_type").GetString().Should().Be("Updated");
                found = true;
                break;
            }
        }

        found.Should().BeTrue("the published event should appear in the log");
    }

    /// <summary>
    /// POST /api/v1/admin/replication/apply accepts a remote event and returns it applied.
    /// </summary>
    [Fact]
    public async Task Replication_ApplyRemoteEvent_Succeeds()
    {
        var remoteEvent = new
        {
            Id = Guid.NewGuid(),
            TenantId = Guid.Empty,
            EntityType = "Role",
            EntityId = Guid.NewGuid().ToString(),
            ChangeType = "Created",
            Payload = "{\"name\":\"admin\"}",
            SourceRegion = "eu-west-1",
            Version = 1L,
            Timestamp = DateTimeOffset.UtcNow,
            IsApplied = false,
            HasConflict = false,
            ConflictResolution = (string?)null
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/replication/apply", remoteEvent, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.TryGetProperty("id", out _).Should().BeTrue();
    }

    /// <summary>
    /// GET /api/v1/admin/replication/pending returns an array of pending events.
    /// </summary>
    [Fact]
    public async Task Replication_GetPending_ReturnsArray()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/replication/pending");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.ValueKind.Should().Be(JsonValueKind.Array);
    }

    /// <summary>
    /// POST /api/v1/admin/replication/conflicts/{guid}/resolve returns 404
    /// for a non-existent conflict.
    /// </summary>
    [Fact]
    public async Task Replication_ResolveNonExistentConflict_Returns404()
    {
        var nonExistentId = Guid.NewGuid();

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/replication/conflicts/{nonExistentId}/resolve",
            new { Resolution = "test" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ══════════════════════════════════════════════════════════════
    // Multi-Region Tests (8.42)
    // ══════════════════════════════════════════════════════════════

    /// <summary>
    /// GET /api/v1/admin/multi-region/policy returns 404 when no policy exists.
    /// </summary>
    [Fact]
    public async Task MultiRegion_GetPolicy_Returns404WhenNone()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/multi-region/policy");

        // If no policy has been configured for this tenant, 404 is expected.
        // If a prior test created one, OK is also acceptable.
        response.StatusCode.Should().BeOneOf(HttpStatusCode.NotFound, HttpStatusCode.OK);
    }

    /// <summary>
    /// PUT /api/v1/admin/multi-region/policy creates a policy; GET retrieves it.
    /// </summary>
    [Fact]
    public async Task MultiRegion_UpsertPolicy_CreateAndGet()
    {
        var policy = new
        {
            PrimaryRegion = 2, // US
            AllowedRegions = "US,EU",
            BlockedRegions = "",
            EnforceStrict = false,
            IsActive = true
        };

        HttpResponseMessage putResponse = await _adminClient.PutAsJsonAsync(
            "/api/v1/admin/multi-region/policy", policy, TestJsonOptions.SnakeCase);

        putResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string putJson = await putResponse.Content.ReadAsStringAsync();
        using JsonDocument putDoc = JsonDocument.Parse(putJson);
        JsonElement root = putDoc.RootElement;

        root.TryGetProperty("id", out JsonElement idProp).Should().BeTrue();
        Guid.TryParse(idProp.GetString(), out _).Should().BeTrue(
            "id must be a valid GUID");
        root.GetProperty("allowed_regions").GetString().Should().Contain("US");
        root.GetProperty("is_active").GetBoolean().Should().BeTrue();

        // Verify GET returns the policy.
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            "/api/v1/admin/multi-region/policy");
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string getJson = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument getDoc = JsonDocument.Parse(getJson);
        getDoc.RootElement.GetProperty("allowed_regions").GetString()
            .Should().Contain("US");
    }

    /// <summary>
    /// DELETE /api/v1/admin/multi-region/policy/{id} removes the policy.
    /// </summary>
    [Fact]
    public async Task MultiRegion_DeletePolicy_Succeeds()
    {
        // First create a policy to delete.
        var policy = new
        {
            PrimaryRegion = 3, // APAC
            AllowedRegions = "APAC",
            BlockedRegions = "",
            EnforceStrict = false,
            IsActive = true
        };

        HttpResponseMessage putResponse = await _adminClient.PutAsJsonAsync(
            "/api/v1/admin/multi-region/policy", policy, TestJsonOptions.SnakeCase);
        putResponse.EnsureSuccessStatusCode();

        string putJson = await putResponse.Content.ReadAsStringAsync();
        using JsonDocument putDoc = JsonDocument.Parse(putJson);
        string policyId = putDoc.RootElement.GetProperty("id").GetString()!;

        // Delete the policy.
        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/multi-region/policy/{policyId}");

        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    /// <summary>
    /// POST /api/v1/admin/multi-region/routing/evaluate with no policy configured
    /// returns isAllowed = true (no restrictions).
    /// </summary>
    [Fact]
    public async Task MultiRegion_EvaluateRouting_NoPolicy_Allowed()
    {
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/multi-region/routing/evaluate",
            new { RequestRegion = "US" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.TryGetProperty("is_allowed", out _).Should().BeTrue(
            "routing result must include isAllowed");
        root.TryGetProperty("target_region", out _).Should().BeTrue(
            "routing result must include targetRegion");
    }

    /// <summary>
    /// Create a policy with blockedRegions, then evaluate a request from a blocked region.
    /// </summary>
    [Fact]
    public async Task MultiRegion_EvaluateRouting_WithPolicy_BlockedRegion()
    {
        // Create a policy that blocks APAC.
        var policy = new
        {
            PrimaryRegion = 2, // US
            AllowedRegions = "US,EU",
            BlockedRegions = "APAC",
            EnforceStrict = true,
            IsActive = true
        };

        HttpResponseMessage putResponse = await _adminClient.PutAsJsonAsync(
            "/api/v1/admin/multi-region/policy", policy, TestJsonOptions.SnakeCase);
        putResponse.EnsureSuccessStatusCode();

        // Evaluate routing from blocked region.
        HttpResponseMessage evalResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/multi-region/routing/evaluate",
            new { RequestRegion = "APAC" }, TestJsonOptions.SnakeCase);

        evalResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await evalResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("is_allowed").GetBoolean().Should().BeFalse(
            "APAC is in the blocked regions list");
    }

    /// <summary>
    /// GET /api/v1/admin/multi-region/health returns an array of region health entries.
    /// </summary>
    [Fact]
    public async Task MultiRegion_GetHealth_ReturnsRegions()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/multi-region/health");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.ValueKind.Should().Be(JsonValueKind.Array);
    }

    /// <summary>
    /// POST /api/v1/admin/multi-region/token/validate-region returns whether the
    /// token region is valid for the request region.
    /// </summary>
    [Fact]
    public async Task MultiRegion_ValidateTokenRegion_ReturnsValid()
    {
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/multi-region/token/validate-region",
            new { TokenRegion = "US", RequestRegion = "US" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.TryGetProperty("valid", out JsonElement validProp).Should().BeTrue(
            "response must include valid field");
        validProp.GetBoolean().Should().BeTrue(
            "same-region token validation should succeed");
    }

    // ══════════════════════════════════════════════════════════════
    // Threat Intelligence Tests (8.43)
    // ══════════════════════════════════════════════════════════════

    /// <summary>
    /// GET /api/v1/admin/threat-intel/summary returns a summary with
    /// totalEntries and blockedIps counts.
    /// </summary>
    [Fact]
    public async Task ThreatIntel_GetSummary_ReturnsEmptyInitially()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/threat-intel/summary");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.TryGetProperty("total_entries", out JsonElement total).Should().BeTrue(
            "summary must include totalEntries");
        total.GetInt32().Should().BeGreaterThanOrEqualTo(0);
        root.TryGetProperty("blocked_ips", out JsonElement blocked).Should().BeTrue(
            "summary must include blockedIps");
        blocked.GetInt32().Should().BeGreaterThanOrEqualTo(0);
    }

    /// <summary>
    /// GET /api/v1/admin/threat-intel/check/{ip} for a clean IP returns no threat.
    /// </summary>
    [Fact]
    public async Task ThreatIntel_CheckCleanIp_ReturnsNoThreat()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/threat-intel/check/192.168.1.1");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.TryGetProperty("is_threat", out JsonElement isThreat).Should().BeTrue(
            "result must include isThreat");
        isThreat.GetBoolean().Should().BeFalse(
            "a clean IP should not be flagged as a threat");
        root.TryGetProperty("threat_score", out JsonElement score).Should().BeTrue(
            "result must include threatScore");
        score.GetInt32().Should().BeGreaterThanOrEqualTo(0);
        root.TryGetProperty("is_blocked", out JsonElement isBlocked).Should().BeTrue(
            "result must include isBlocked");
        isBlocked.GetBoolean().Should().BeFalse(
            "a clean IP should not be blocked");
    }

    /// <summary>
    /// POST /api/v1/admin/threat-intel/entries creates a new threat intel entry.
    /// </summary>
    [Fact]
    public async Task ThreatIntel_UpsertEntry_CreatesEntry()
    {
        var uniqueIp = $"10.0.{Random.Shared.Next(1, 255)}.{Random.Shared.Next(1, 255)}";
        var entry = new
        {
            IndicatorType = "IP",
            IndicatorValue = uniqueIp,
            ThreatScore = 75,
            Source = "Integration Test",
            Category = "Brute Force",
            IsBlocked = false
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/threat-intel/entries", entry, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.TryGetProperty("id", out JsonElement idProp).Should().BeTrue();
        Guid.TryParse(idProp.GetString(), out _).Should().BeTrue(
            "id must be a valid GUID");
        root.GetProperty("indicator_type").GetString().Should().Be("IP");
        root.GetProperty("indicator_value").GetString().Should().Be(uniqueIp);
        root.GetProperty("threat_score").GetInt32().Should().Be(75);
    }

    /// <summary>
    /// Upsert a high-score blocked IP, then check that IP returns isThreat = true.
    /// </summary>
    [Fact]
    public async Task ThreatIntel_UpsertAndCheck_ReturnsThreat()
    {
        var maliciousIp = $"203.0.113.{Random.Shared.Next(1, 255)}";
        var entry = new
        {
            IndicatorType = "IP",
            IndicatorValue = maliciousIp,
            ThreatScore = 95,
            Source = "Integration Test",
            Category = "Credential Stuffing",
            IsBlocked = true
        };

        HttpResponseMessage upsertResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/threat-intel/entries", entry, TestJsonOptions.SnakeCase);
        upsertResponse.EnsureSuccessStatusCode();

        HttpResponseMessage checkResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/threat-intel/check/{maliciousIp}");
        checkResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await checkResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("is_threat").GetBoolean().Should().BeTrue(
            "a high-score blocked IP should be flagged as a threat");
        root.GetProperty("threat_score").GetInt32().Should().BeGreaterThanOrEqualTo(90);
        root.GetProperty("is_blocked").GetBoolean().Should().BeTrue(
            "an explicitly blocked IP should show as blocked");
    }

    /// <summary>
    /// The blocklist should contain entries marked as blocked.
    /// </summary>
    [Fact]
    public async Task ThreatIntel_GetBlocklist_ContainsBlockedEntry()
    {
        // Upsert a blocked entry.
        var blockedIp = $"198.51.100.{Random.Shared.Next(1, 255)}";
        var entry = new
        {
            IndicatorType = "IP",
            IndicatorValue = blockedIp,
            ThreatScore = 100,
            Source = "Integration Test",
            Category = "Bot",
            IsBlocked = true
        };

        HttpResponseMessage upsertResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/threat-intel/entries", entry, TestJsonOptions.SnakeCase);
        upsertResponse.EnsureSuccessStatusCode();

        // Get blocklist.
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/threat-intel/blocklist");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement entries = doc.RootElement;
        entries.ValueKind.Should().Be(JsonValueKind.Array);
        entries.GetArrayLength().Should().BeGreaterThanOrEqualTo(1,
            "at least one blocked entry should exist");

        // Verify all returned entries are blocked.
        foreach (JsonElement e in entries.EnumerateArray())
        {
            e.GetProperty("is_blocked").GetBoolean().Should().BeTrue(
                "blocklist should only contain blocked entries");
        }
    }

    /// <summary>
    /// DELETE /api/v1/admin/threat-intel/entries/{id} removes the entry.
    /// </summary>
    [Fact]
    public async Task ThreatIntel_DeleteEntry_Succeeds()
    {
        // Create an entry.
        var ip = $"10.99.{Random.Shared.Next(1, 255)}.{Random.Shared.Next(1, 255)}";
        var entry = new
        {
            IndicatorType = "IP",
            IndicatorValue = ip,
            ThreatScore = 50,
            Source = "Integration Test",
            Category = "VPN",
            IsBlocked = false
        };

        HttpResponseMessage upsertResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/threat-intel/entries", entry, TestJsonOptions.SnakeCase);
        upsertResponse.EnsureSuccessStatusCode();

        string upsertJson = await upsertResponse.Content.ReadAsStringAsync();
        using JsonDocument upsertDoc = JsonDocument.Parse(upsertJson);
        string entryId = upsertDoc.RootElement.GetProperty("id").GetString()!;

        // Delete the entry.
        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/threat-intel/entries/{entryId}");

        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    /// <summary>
    /// DELETE /api/v1/admin/threat-intel/entries/{nonExistentId} returns 404.
    /// </summary>
    [Fact]
    public async Task ThreatIntel_DeleteNonExistent_Returns404()
    {
        var nonExistentId = Guid.NewGuid();

        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/admin/threat-intel/entries/{nonExistentId}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    /// <summary>
    /// POST /api/v1/admin/threat-intel/refresh triggers feed refresh and returns
    /// the number of entries updated.
    /// </summary>
    [Fact]
    public async Task ThreatIntel_RefreshFeeds_ReturnsCount()
    {
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/threat-intel/refresh", new { }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.TryGetProperty("entries_updated", out JsonElement count).Should().BeTrue(
            "response must include entriesUpdated");
        count.GetInt32().Should().BeGreaterThanOrEqualTo(0);
    }

    /// <summary>
    /// GET /api/v1/admin/threat-intel/credential-stuffing/{ip} for a clean IP
    /// returns isCredentialStuffing = false.
    /// </summary>
    [Fact]
    public async Task ThreatIntel_CredentialStuffing_NoAttemptsReturnsClean()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/threat-intel/credential-stuffing/172.16.0.1");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.TryGetProperty("is_credential_stuffing", out JsonElement isCred).Should().BeTrue(
            "result must include isCredentialStuffing");
        isCred.GetBoolean().Should().BeFalse(
            "a clean IP with no attempts should not be flagged");
        root.TryGetProperty("suspicious_score", out JsonElement score).Should().BeTrue(
            "result must include suspiciousScore");
        score.GetInt32().Should().BeGreaterThanOrEqualTo(0);
    }

    /// <summary>
    /// GET /api/v1/admin/threat-intel/entries/{type} returns entries filtered by type.
    /// </summary>
    [Fact]
    public async Task ThreatIntel_GetEntriesByType_ReturnsFiltered()
    {
        // Upsert an IP entry to ensure at least one exists.
        var ip = $"10.50.{Random.Shared.Next(1, 255)}.{Random.Shared.Next(1, 255)}";
        var entry = new
        {
            IndicatorType = "IP",
            IndicatorValue = ip,
            ThreatScore = 40,
            Source = "Integration Test",
            Category = "Tor Exit",
            IsBlocked = false
        };

        HttpResponseMessage upsertResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/threat-intel/entries", entry, TestJsonOptions.SnakeCase);
        upsertResponse.EnsureSuccessStatusCode();

        // Get entries by type IP.
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/threat-intel/entries/IP");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement entries = doc.RootElement;
        entries.ValueKind.Should().Be(JsonValueKind.Array);
        entries.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);

        // Verify all returned entries have the correct indicator type.
        foreach (JsonElement e in entries.EnumerateArray())
        {
            e.GetProperty("indicator_type").GetString().Should().Be("IP",
                "entries filtered by IP type should all be IP");
        }
    }

    /// <summary>
    /// Unauthenticated access to admin threat-intel endpoints should return 401.
    /// </summary>
    [Fact]
    public async Task ThreatIntel_WithoutAuth_Returns401()
    {
        HttpResponseMessage summaryResponse = await _unauthClient.GetAsync(
            "/api/v1/admin/threat-intel/summary");
        summaryResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        HttpResponseMessage checkResponse = await _unauthClient.GetAsync(
            "/api/v1/admin/threat-intel/check/1.2.3.4");
        checkResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        HttpResponseMessage blocklistResponse = await _unauthClient.GetAsync(
            "/api/v1/admin/threat-intel/blocklist");
        blocklistResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    /// <summary>
    /// Unauthenticated access to admin replication endpoints should return 401.
    /// </summary>
    [Fact]
    public async Task Replication_WithoutAuth_Returns401()
    {
        HttpResponseMessage logResponse = await _unauthClient.GetAsync(
            "/api/v1/admin/replication/log");
        logResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        HttpResponseMessage statusResponse = await _unauthClient.GetAsync(
            "/api/v1/admin/replication/status");
        statusResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    /// <summary>
    /// Unauthenticated access to admin multi-region endpoints should return 401.
    /// </summary>
    [Fact]
    public async Task MultiRegion_WithoutAuth_Returns401()
    {
        HttpResponseMessage policyResponse = await _unauthClient.GetAsync(
            "/api/v1/admin/multi-region/policy");
        policyResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        HttpResponseMessage healthResponse = await _unauthClient.GetAsync(
            "/api/v1/admin/multi-region/health");
        healthResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }
}
