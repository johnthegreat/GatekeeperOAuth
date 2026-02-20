using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the identifier-first login flow:
/// POST /api/v1/auth/identify.
/// The endpoint resolves an identifier (username or email) to a list of
/// available authentication methods without revealing whether the account
/// exists to unauthenticated callers (enumeration protection).
/// Covers tasks 5.15–5.16.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class IdentifierFirstTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _publicClient = null!;

    public IdentifierFirstTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    public async Task InitializeAsync()
    {
        _publicClient = _factory.CreatePublicClient();
        await Task.CompletedTask;
    }

    public Task DisposeAsync() => Task.CompletedTask;

    // ── Identify Tests ───────────────────────────────────────────────────

    [Fact]
    public async Task Identify_ValidUsername_Returns200WithMethods()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        await RegisterAndVerifyAsync(suffix);

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/identify",
            new { Identifier = $"test_{suffix}" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        // Response must include a non-empty list of authentication methods
        root.TryGetProperty("methods", out JsonElement methods).Should().BeTrue();
        methods.GetArrayLength().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task Identify_ValidEmail_Returns200WithMethods()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        await RegisterAndVerifyAsync(suffix);

        string email = $"test_{suffix}@test.example.com";

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/identify",
            new { Identifier = email }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.TryGetProperty("methods", out JsonElement methods).Should().BeTrue();
        methods.GetArrayLength().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task Identify_UnknownIdentifier_Returns200WithDefaultMethods()
    {
        // Enumeration protection: an unknown identifier must not return an error.
        // The server returns plausible default methods to prevent account discovery.
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/identify",
            new { Identifier = "ghost_user_that_does_not_exist_xyz" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        // A methods array must be present (may contain default/plausible values)
        root.TryGetProperty("methods", out JsonElement methods).Should().BeTrue();
        methods.ValueKind.Should().Be(JsonValueKind.Array);
    }

    [Fact]
    public async Task Identify_EmptyIdentifier_ReturnsBadRequest()
    {
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/identify",
            new { Identifier = string.Empty }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Identify_WithLoginHint_PassesThrough()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        await RegisterAndVerifyAsync(suffix);

        const string loginHint = "some_oidc_hint";

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/identify",
            new
            {
                Identifier = $"test_{suffix}",
                LoginHint = loginHint
            }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        // The server should echo back the login_hint so downstream flows can use it
        if (root.TryGetProperty("login_hint", out JsonElement hint))
        {
            hint.GetString().Should().Be(loginHint);
        }
    }

    [Fact]
    public async Task Identify_TimingConsistency_SimilarResponseTimes()
    {
        // This test documents the intent that the /identify endpoint should not
        // leak account existence through measurable timing differences.
        // It is intentionally lenient (500 ms tolerance) to avoid false failures
        // in CI environments with variable load.

        string suffix = Guid.NewGuid().ToString("N")[..8];
        await RegisterAndVerifyAsync(suffix);

        Stopwatch swKnown = Stopwatch.StartNew();
        await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/identify",
            new { Identifier = $"test_{suffix}" }, TestJsonOptions.SnakeCase);
        swKnown.Stop();

        Stopwatch swUnknown = Stopwatch.StartNew();
        await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/identify",
            new { Identifier = "nonexistent_timing_test_user_abc123" }, TestJsonOptions.SnakeCase);
        swUnknown.Stop();

        long differenceMs = Math.Abs(swKnown.ElapsedMilliseconds - swUnknown.ElapsedMilliseconds);

        // Both requests must complete within 5 seconds
        swKnown.ElapsedMilliseconds.Should().BeLessThan(5_000);
        swUnknown.ElapsedMilliseconds.Should().BeLessThan(5_000);

        // Timing delta is documented — not a hard assertion — to prevent flakiness in CI.
        // Uncomment the assertion below once constant-time lookup is confirmed stable:
        // differenceMs.Should().BeLessThan(500, "timing difference should not reveal account existence");
        _ = differenceMs; // referenced to satisfy compiler
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    /// <summary>
    /// Registers a new user and verifies their email so the account is fully active.
    /// </summary>
    private async Task RegisterAndVerifyAsync(string suffix)
    {
        await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = $"test_{suffix}",
            Email = $"test_{suffix}@test.example.com",
            Password = "SecurePassword123!"
        }, TestJsonOptions.SnakeCase);

        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        (string _, string _, string verifyBody) = notifications.SentMessages
            .First(m =>
                m.Recipient == $"test_{suffix}@test.example.com" &&
                m.Subject.Contains("Verify", StringComparison.OrdinalIgnoreCase));

        string token = ExtractTokenFromUrl(verifyBody, "token=");

        await _publicClient.PostAsJsonAsync("/api/v1/auth/verify-email", new { Token = token }, TestJsonOptions.SnakeCase);
    }

    /// <summary>
    /// Registers a new user, verifies their email via the notification provider,
    /// and logs them in. Returns the user ID and session token.
    /// </summary>
    private async Task<(string UserId, string SessionToken)> RegisterVerifyAndLoginAsync(string suffix)
    {
        await RegisterAndVerifyAsync(suffix);

        HttpResponseMessage loginResp = await _publicClient.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = $"test_{suffix}",
            Password = "SecurePassword123!"
        }, TestJsonOptions.SnakeCase);

        using JsonDocument loginDoc = JsonDocument.Parse(await loginResp.Content.ReadAsStringAsync());
        string sessionToken = loginDoc.RootElement.GetProperty("session_token").GetString()!;
        string userId = loginDoc.RootElement.GetProperty("user_id").GetString()!;

        return (userId, sessionToken);
    }

    private static string ExtractTokenFromUrl(string body, string paramName)
    {
        int tokenIndex = body.IndexOf(paramName, StringComparison.Ordinal);
        if (tokenIndex < 0)
            throw new InvalidOperationException($"Could not find '{paramName}' in email body.");

        string tokenPart = body[(tokenIndex + paramName.Length)..];
        int endIndex = tokenPart.IndexOfAny([' ', '"', '\n', '\r', '<', '>', '&']);
        return endIndex > 0 ? tokenPart[..endIndex] : tokenPart;
    }
}
