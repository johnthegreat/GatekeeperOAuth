using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Infrastructure.Services;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for feature flag CRUD, toggle behaviour,
/// rollout percentage gating, tenant scoping, and config reload.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class FeatureFlagTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _unauthClient;

    public FeatureFlagTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _unauthClient = factory.CreateClient();
    }

    // ── CRUD ──────────────────────────────────────────────────────

    [Fact]
    public async Task CreateFlag_ReturnsCreated()
    {
        string key = $"test.flag.{Guid.NewGuid():N}";

        var request = new
        {
            Key = key,
            IsEnabled = true,
            Description = "Integration test flag"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/feature-flags", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("key").GetString().Should().Be(key);
        root.GetProperty("is_enabled").GetBoolean().Should().BeTrue();
        root.GetProperty("description").GetString().Should().Be("Integration test flag");
    }

    [Fact]
    public async Task GetFlag_ByKey_ReturnsFlag()
    {
        string key = $"test.read.{Guid.NewGuid():N}";
        await CreateFlagAsync(key, enabled: false);

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/feature-flags/{key}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("key").GetString().Should().Be(key);
        doc.RootElement.GetProperty("is_enabled").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task GetFlag_NonExistentKey_Returns404()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/feature-flags/nonexistent.flag.xyz");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ListFlags_ReturnsAllFlags()
    {
        string key1 = $"test.list.a.{Guid.NewGuid():N}";
        string key2 = $"test.list.b.{Guid.NewGuid():N}";
        await CreateFlagAsync(key1, enabled: true);
        await CreateFlagAsync(key2, enabled: false);

        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/feature-flags");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        // At minimum, the two flags we just created should appear.
        JsonElement.ArrayEnumerator items = doc.RootElement.EnumerateArray();
        List<string> keys = items.Select(item => item.GetProperty("key").GetString()!).ToList();
        keys.Should().Contain(key1);
        keys.Should().Contain(key2);
    }

    // ── Toggle ────────────────────────────────────────────────────

    [Fact]
    public async Task UpdateFlag_ToggleEnabled_ReturnsUpdatedFlag()
    {
        string key = $"test.toggle.{Guid.NewGuid():N}";
        await CreateFlagAsync(key, enabled: false);

        var updateRequest = new { IsEnabled = true };

        HttpResponseMessage response = await _adminClient.PutAsJsonAsync(
            $"/api/v1/feature-flags/{key}", updateRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("is_enabled").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task UpdateFlag_NonExistentKey_Returns404()
    {
        var updateRequest = new { IsEnabled = true };

        HttpResponseMessage response = await _adminClient.PutAsJsonAsync(
            "/api/v1/feature-flags/does.not.exist", updateRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Delete ────────────────────────────────────────────────────

    [Fact]
    public async Task DeleteFlag_ExistingKey_Returns204()
    {
        string key = $"test.delete.{Guid.NewGuid():N}";
        await CreateFlagAsync(key, enabled: true);

        HttpResponseMessage response = await _adminClient.DeleteAsync(
            $"/api/v1/feature-flags/{key}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify the flag is gone.
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/feature-flags/{key}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task DeleteFlag_NonExistentKey_Returns404()
    {
        HttpResponseMessage response = await _adminClient.DeleteAsync(
            "/api/v1/feature-flags/does.not.exist.delete");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Rollout Percentage Gating ─────────────────────────────────

    [Fact]
    public async Task CreateFlag_WithRolloutPercentage_CreatesSuccessfully()
    {
        string key = $"test.rollout.{Guid.NewGuid():N}";

        var request = new
        {
            Key = key,
            IsEnabled = true,
            RolloutPercentage = 50,
            Description = "50% rollout test"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/feature-flags", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("rollout_percentage").GetInt32().Should().Be(50);
    }

    [Fact]
    public async Task CreateFlag_WithInvalidRolloutPercentage_Returns400()
    {
        var request = new
        {
            Key = $"test.bad.rollout.{Guid.NewGuid():N}",
            IsEnabled = true,
            RolloutPercentage = 150 // invalid
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/feature-flags", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public void RolloutGating_IsInRollout_DeterministicForSameInput()
    {
        const string flagKey = "test.deterministic";
        const string contextId = "user-abc-123";
        const int percentage = 50;

        // Calling with the same inputs must always return the same result.
        bool first = FeatureFlagService.IsInRollout(flagKey, contextId, percentage);
        bool second = FeatureFlagService.IsInRollout(flagKey, contextId, percentage);
        bool third = FeatureFlagService.IsInRollout(flagKey, contextId, percentage);

        first.Should().Be(second);
        second.Should().Be(third);
    }

    [Fact]
    public void RolloutGating_ZeroPercent_AlwaysDisabled()
    {
        bool result = FeatureFlagService.IsInRollout("test.flag", "any-context", 0);
        result.Should().BeFalse();
    }

    [Fact]
    public void RolloutGating_HundredPercent_AlwaysEnabled()
    {
        bool result = FeatureFlagService.IsInRollout("test.flag", "any-context", 100);
        result.Should().BeTrue();
    }

    [Fact]
    public void RolloutGating_DifferentContexts_ProduceDistribution()
    {
        const string flagKey = "test.distribution";
        const int percentage = 50;
        int enabledCount = 0;
        const int sampleSize = 1000;

        for (int i = 0; i < sampleSize; i++)
        {
            bool enabled = FeatureFlagService.IsInRollout(flagKey, $"context-{i}", percentage);
            if (enabled) enabledCount++;
        }

        // With 1000 samples and 50% target, expect roughly 400–600 enabled.
        enabledCount.Should().BeInRange(350, 650,
            "the hash-based distribution should be roughly uniform for a 50% rollout");
    }

    // ── Tenant-Scoped Flags ───────────────────────────────────────

    [Fact]
    public async Task CreateFlag_TenantScoped_StoresCorrectly()
    {
        string key = $"test.tenant.{Guid.NewGuid():N}";
        Guid tenantId = Guid.NewGuid();

        var request = new
        {
            Key = key,
            IsEnabled = true,
            TenantId = tenantId,
            Description = "Tenant-scoped flag"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/feature-flags", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("tenant_id").GetGuid().Should().Be(tenantId);
    }

    // ── Config Reload ─────────────────────────────────────────────

    [Fact]
    public async Task ConfigReload_Returns200WithConfirmation()
    {
        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/feature-flags/config/reload", content: null);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("message").GetString()
            .Should().Contain("reload");
    }

    [Fact]
    public async Task ConfigReload_Unauthenticated_Returns401Or403()
    {
        HttpResponseMessage response = await _unauthClient.PostAsync(
            "/api/v1/feature-flags/config/reload", content: null);

        // CSRF middleware returns 403 when no X-CSRF-Token header is present on POST;
        // AdminApiKeyMiddleware returns 401 when no X-Api-Key header is present.
        // Either is acceptable — both indicate the request is not authorized.
        response.StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    // ── Auth Guard ────────────────────────────────────────────────

    [Fact]
    public async Task FeatureFlags_Unauthenticated_Returns401()
    {
        HttpResponseMessage response = await _unauthClient.GetAsync("/api/v1/feature-flags");
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ── Helpers ────────────────────────────────────────────────────

    private async Task<string> CreateFlagAsync(string key, bool enabled, Guid? tenantId = null)
    {
        var request = new
        {
            Key = key,
            IsEnabled = enabled,
            TenantId = tenantId,
            Description = $"Test flag for {key}"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/feature-flags", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().BeOneOf(HttpStatusCode.Created, HttpStatusCode.OK);
        return key;
    }
}
