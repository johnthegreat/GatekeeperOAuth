using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the Hooks System (Stream 11: tasks 5.41-5.46).
/// Validates hook CRUD operations, test endpoint, and execution logs.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class HooksTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _unauthClient;

    public HooksTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _unauthClient = factory.CreateClient();
    }

    // ── Hook CRUD ──────────────────────────────────────────────────

    [Fact]
    public async Task CreateHook_ValidRequest_Returns201WithSecret()
    {
        var request = new
        {
            Name = "Test Hook",
            EventType = "UserLoginSucceeded",
            Url = "https://example.com/webhook",
            TimeoutSeconds = 5,
            MaxRetries = 2,
            IsActive = true
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/hooks", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("hook").GetProperty("id").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("hook").GetProperty("name").GetString().Should().Be("Test Hook");
        root.GetProperty("hook").GetProperty("event_type").GetString().Should().Be("UserLoginSucceeded");
        root.GetProperty("hook").GetProperty("url").GetString().Should().Be("https://example.com/webhook");
        root.GetProperty("hook").GetProperty("has_secret").GetBoolean().Should().BeTrue();
        root.GetProperty("hook").GetProperty("is_active").GetBoolean().Should().BeTrue();
        root.GetProperty("secret").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("secret").GetString()!.Length.Should().Be(64); // 32 bytes = 64 hex chars
    }

    [Fact]
    public async Task CreateHook_InvalidEventType_Returns400()
    {
        var request = new
        {
            Name = "Bad Hook",
            EventType = "NotARealEventType",
            Url = "https://example.com/webhook"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/hooks", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task CreateHook_InvalidUrl_Returns400()
    {
        var request = new
        {
            Name = "Bad URL Hook",
            EventType = "UserLoginSucceeded",
            Url = "not-a-url"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/hooks", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task CreateHook_EmptyName_Returns400()
    {
        var request = new
        {
            Name = "",
            EventType = "UserLoginSucceeded",
            Url = "https://example.com/webhook"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/hooks", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task GetHookById_Exists_Returns200()
    {
        // Create a hook first
        Guid hookId = await CreateTestHookAsync("Get-By-Id Hook");

        HttpResponseMessage response = await _adminClient.GetAsync($"/api/v1/hooks/{hookId}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("id").GetString().Should().Be(hookId.ToString());
        doc.RootElement.GetProperty("name").GetString().Should().Be("Get-By-Id Hook");
    }

    [Fact]
    public async Task GetHookById_NotExists_Returns404()
    {
        HttpResponseMessage response = await _adminClient.GetAsync($"/api/v1/hooks/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ListHooks_ReturnsArray()
    {
        // Create a hook to ensure at least one exists
        await CreateTestHookAsync("List-Hook");

        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/hooks");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);
    }

    [Fact]
    public async Task ListHooks_FilterByEventType_ReturnsFiltered()
    {
        await CreateTestHookAsync("Token-Hook", "TokenIssued");

        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/hooks?eventType=TokenIssued");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        foreach (JsonElement hook in doc.RootElement.EnumerateArray())
        {
            hook.GetProperty("event_type").GetString().Should().Be("TokenIssued");
        }
    }

    [Fact]
    public async Task ListHooks_FilterByActive_ReturnsFiltered()
    {
        await CreateTestHookAsync("Active-Hook");

        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/hooks?isActive=true");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        foreach (JsonElement hook in doc.RootElement.EnumerateArray())
        {
            hook.GetProperty("is_active").GetBoolean().Should().BeTrue();
        }
    }

    [Fact]
    public async Task UpdateHook_ValidRequest_Returns200()
    {
        Guid hookId = await CreateTestHookAsync("Update-Me Hook");

        var updateRequest = new
        {
            Name = "Updated Hook Name",
            IsActive = false,
            TimeoutSeconds = 15
        };

        HttpResponseMessage response = await _adminClient.PutAsJsonAsync($"/api/v1/hooks/{hookId}", updateRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("name").GetString().Should().Be("Updated Hook Name");
        doc.RootElement.GetProperty("is_active").GetBoolean().Should().BeFalse();
        doc.RootElement.GetProperty("timeout_seconds").GetInt32().Should().Be(15);
        doc.RootElement.GetProperty("updated_at").GetString().Should().NotBeNull();
    }

    [Fact]
    public async Task UpdateHook_NotExists_Returns404()
    {
        var updateRequest = new
        {
            Name = "Ghost Hook"
        };

        HttpResponseMessage response = await _adminClient.PutAsJsonAsync($"/api/v1/hooks/{Guid.NewGuid()}", updateRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task UpdateHook_InvalidEventType_Returns400()
    {
        Guid hookId = await CreateTestHookAsync("Update-Bad-Event Hook");

        var updateRequest = new
        {
            EventType = "NotARealEvent"
        };

        HttpResponseMessage response = await _adminClient.PutAsJsonAsync($"/api/v1/hooks/{hookId}", updateRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task DeleteHook_Exists_Returns204()
    {
        Guid hookId = await CreateTestHookAsync("Delete-Me Hook");

        HttpResponseMessage response = await _adminClient.DeleteAsync($"/api/v1/hooks/{hookId}");

        response.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify it's actually deleted
        HttpResponseMessage getResponse = await _adminClient.GetAsync($"/api/v1/hooks/{hookId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task DeleteHook_NotExists_Returns404()
    {
        HttpResponseMessage response = await _adminClient.DeleteAsync($"/api/v1/hooks/{Guid.NewGuid()}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Test Endpoint ──────────────────────────────────────────────

    [Fact]
    public async Task TestHook_Exists_ReturnsResult()
    {
        // Create a hook pointing to a non-existent URL (will fail, but that's fine for testing)
        Guid hookId = await CreateTestHookAsync("Test-Endpoint Hook", url: "https://localhost:9999/nonexistent");

        HttpResponseMessage response = await _adminClient.PostAsync($"/api/v1/hooks/{hookId}/test", null);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        // The request will fail (connection refused), but the endpoint itself should work
        doc.RootElement.TryGetProperty("success", out _).Should().BeTrue();
        doc.RootElement.TryGetProperty("duration_ms", out _).Should().BeTrue();
    }

    [Fact]
    public async Task TestHook_NotExists_Returns404()
    {
        HttpResponseMessage response = await _adminClient.PostAsync($"/api/v1/hooks/{Guid.NewGuid()}/test", null);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Execution Logs ─────────────────────────────────────────────

    [Fact]
    public async Task GetLogs_HookExists_Returns200()
    {
        Guid hookId = await CreateTestHookAsync("Logs Hook");

        HttpResponseMessage response = await _adminClient.GetAsync($"/api/v1/hooks/{hookId}/logs");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.ValueKind.Should().Be(JsonValueKind.Array);
    }

    [Fact]
    public async Task GetLogs_HookNotExists_Returns404()
    {
        HttpResponseMessage response = await _adminClient.GetAsync($"/api/v1/hooks/{Guid.NewGuid()}/logs");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task GetLogs_AfterTestExecution_ContainsEntry()
    {
        // Create a hook and test it to generate a log entry
        Guid hookId = await CreateTestHookAsync("Logs-After-Test Hook", url: "https://localhost:9999/nonexistent");

        // Execute test (will fail but generates a log)
        await _adminClient.PostAsync($"/api/v1/hooks/{hookId}/test", null);

        // Check logs
        HttpResponseMessage logsResponse = await _adminClient.GetAsync($"/api/v1/hooks/{hookId}/logs");
        logsResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await logsResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);

        JsonElement firstLog = doc.RootElement[0];
        firstLog.GetProperty("hook_definition_id").GetString().Should().Be(hookId.ToString());
        firstLog.TryGetProperty("attempt_number", out _).Should().BeTrue();
        firstLog.TryGetProperty("duration_ms", out _).Should().BeTrue();
    }

    // ── HMAC Signature ─────────────────────────────────────────────

    [Fact]
    public async Task CreateHook_SecretIsGeneratedAndHashed()
    {
        var request = new
        {
            Name = "HMAC Hook",
            EventType = "UserLoginSucceeded",
            Url = "https://example.com/webhook"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/hooks", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        string secret = doc.RootElement.GetProperty("secret").GetString()!;
        secret.Should().NotBeNullOrEmpty();
        secret.Length.Should().Be(64); // 32 bytes hex encoded

        // The hook should have hasSecret = true but secret not stored in response
        doc.RootElement.GetProperty("hook").GetProperty("has_secret").GetBoolean().Should().BeTrue();

        // Getting the hook by ID should NOT return the secret
        string hookId = doc.RootElement.GetProperty("hook").GetProperty("id").GetString()!;
        HttpResponseMessage getResponse = await _adminClient.GetAsync($"/api/v1/hooks/{hookId}");
        string getJson = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument getDoc = JsonDocument.Parse(getJson);
        getDoc.RootElement.TryGetProperty("secret", out _).Should().BeFalse();
    }

    // ── Helper Methods ─────────────────────────────────────────────

    /// <summary>
    /// Creates a test hook and returns its ID.
    /// </summary>
    private async Task<Guid> CreateTestHookAsync(
        string name,
        string eventType = "UserLoginSucceeded",
        string url = "https://example.com/webhook")
    {
        var request = new
        {
            Name = name,
            EventType = eventType,
            Url = url,
            TimeoutSeconds = 5,
            MaxRetries = 1,
            IsActive = true
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/hooks", request, TestJsonOptions.SnakeCase);
        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return Guid.Parse(doc.RootElement.GetProperty("hook").GetProperty("id").GetString()!);
    }
}
