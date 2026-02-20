using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the device fingerprinting feature (tasks 5.17–5.18).
///
/// The tests cover:
/// <list type="bullet">
///   <item>Determinism — identical inputs always produce the same hash.</item>
///   <item>Collision resistance — differing inputs produce different hashes.</item>
///   <item>Session binding — fingerprint binding requires a valid, authenticated session.</item>
///   <item>Constant-time comparison — <see cref="IDeviceFingerprintService.ValidateFingerprint"/>
///       returns the correct result for matching and non-matching inputs.</item>
///   <item>Anomaly detection — a fingerprint change on a bound session is flagged.</item>
/// </list>
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class DeviceFingerprintTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _publicClient = null!;

    /// <summary>
    /// Initialises a new instance of <see cref="DeviceFingerprintTests"/>.
    /// </summary>
    public DeviceFingerprintTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    /// <inheritdoc />
    public async Task InitializeAsync()
    {
        _publicClient = _factory.CreatePublicClient();
        await Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task DisposeAsync() => Task.CompletedTask;

    // ── Fingerprint generation ───────────────────────────────────────────

    /// <summary>
    /// Calling GenerateFingerprint with the same inputs twice must produce
    /// the exact same SHA-256 hex string (determinism requirement).
    /// </summary>
    [Fact]
    public void Fingerprint_Generation_Consistent()
    {
        IDeviceFingerprintService service = ResolveService();

        string fp1 = service.GenerateFingerprint(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
            "en-US,en;q=0.9",
            "1920x1080");

        string fp2 = service.GenerateFingerprint(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
            "en-US,en;q=0.9",
            "1920x1080");

        fp1.Should().Be(fp2, "identical inputs must always yield the same fingerprint hash");
        fp1.Should().HaveLength(64, "SHA-256 produces a 32-byte / 64 hex-character digest");
        fp1.Should().MatchRegex("^[0-9a-f]+$", "output must be lowercase hex");
    }

    /// <summary>
    /// Calling GenerateFingerprint with different inputs must produce different
    /// hashes (collision resistance for typical device variation).
    /// </summary>
    [Fact]
    public void Fingerprint_Mismatch_Detected()
    {
        IDeviceFingerprintService service = ResolveService();

        string fp1 = service.GenerateFingerprint(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "en-GB,en;q=0.9",
            "2560x1440");

        string fp2 = service.GenerateFingerprint(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)",
            "fr-FR,fr;q=0.8",
            "390x844");

        fp1.Should().NotBe(fp2, "different device profiles must produce different fingerprints");
    }

    // ── Session binding ──────────────────────────────────────────────────

    /// <summary>
    /// Binding a fingerprint to a non-existent session must not throw and must not
    /// create any fingerprint record — the service silently ignores the request.
    /// Additionally, anomaly detection on a non-existent session returns <c>true</c>
    /// (fail-secure: missing session is treated as an anomaly).
    /// </summary>
    [Fact]
    public async Task Fingerprint_Binding_Requires_Valid_Session()
    {
        IDeviceFingerprintService service = ResolveService();

        // Attempt to bind a fingerprint to a non-existent session.
        // The service should silently return without throwing.
        Guid fakeSessionId = Guid.NewGuid();
        string fingerprint = service.GenerateFingerprint("Agent", "en-US", "1024x768");

        // Must not throw — the service logs a warning and returns.
        await service.BindFingerprintToSessionAsync(fakeSessionId, fingerprint);

        // DetectAnomalyAsync with a non-existent session should flag an anomaly
        // (fail-secure: missing session is treated as suspicious).
        bool anomaly = await service.DetectAnomalyAsync(fakeSessionId, fingerprint);
        anomaly.Should().BeTrue(
            "a non-existent session is treated as an anomaly (fail-secure design)");
    }

    // ── Constant-time validation ─────────────────────────────────────────

    /// <summary>
    /// ValidateFingerprint must return <c>true</c> when the fingerprints match
    /// and <c>false</c> when they differ, regardless of the comparison order.
    /// This exercises the constant-time comparison path.
    /// </summary>
    [Fact]
    public void Fingerprint_Validation_ConstantTime()
    {
        IDeviceFingerprintService service = ResolveService();

        string fpA = service.GenerateFingerprint("AgentA", "en-US", "1024x768");
        string fpB = service.GenerateFingerprint("AgentB", "de-DE", "800x600");

        service.ValidateFingerprint(fpA, fpA).Should().BeTrue(
            "identical fingerprints must validate successfully");

        service.ValidateFingerprint(fpA, fpB).Should().BeFalse(
            "different fingerprints must fail validation");

        // An empty session fingerprint (no fingerprint bound yet) must always pass.
        service.ValidateFingerprint(string.Empty, fpA).Should().BeTrue(
            "an unbound session has no fingerprint to validate against");
    }

    // ── Anomaly detection ────────────────────────────────────────────────

    /// <summary>
    /// DetectAnomalyAsync must return <c>true</c> (anomaly) when a bound session's
    /// fingerprint differs from the fingerprint computed from the current request,
    /// simulating a device switch or session-hijacking scenario.
    ///
    /// The test creates a real session via the login endpoint, binds a fingerprint
    /// to it through the service, then calls DetectAnomalyAsync with a different
    /// fingerprint and asserts that an anomaly is reported.
    /// </summary>
    [Fact]
    public async Task Anomaly_Detection_On_Mismatch()
    {
        // Arrange: create a registered, verified, logged-in user so we have a real session.
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (Guid sessionId, string _) = await CreateAuthenticatedSessionAsync(suffix);

        IDeviceFingerprintService service = ResolveService();

        string originalFingerprint = service.GenerateFingerprint(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            "en-US,en;q=0.9",
            "1920x1080");

        // Bind the original fingerprint to the session.
        await service.BindFingerprintToSessionAsync(sessionId, originalFingerprint);

        // Act: generate a different fingerprint (simulates a different device).
        string differentFingerprint = service.GenerateFingerprint(
            "Mozilla/5.0 (Linux; Android 14; Pixel 8)",
            "zh-CN,zh;q=0.9",
            "412x915");

        bool anomalyDetected = await service.DetectAnomalyAsync(sessionId, differentFingerprint);

        // Assert: the fingerprint change must be flagged as an anomaly.
        anomalyDetected.Should().BeTrue(
            "a fingerprint that differs from the session-bound one must be flagged as an anomaly");

        // Sanity-check: the same fingerprint must NOT be flagged.
        bool noAnomalyOnMatch = await service.DetectAnomalyAsync(sessionId, originalFingerprint);
        noAnomalyOnMatch.Should().BeFalse(
            "the session-bound fingerprint itself must not be flagged as an anomaly");
    }

    // ── Private helpers ──────────────────────────────────────────────────

    /// <summary>
    /// Resolves <see cref="IDeviceFingerprintService"/> from the factory's DI container.
    /// </summary>
    private IDeviceFingerprintService ResolveService()
    {
        IServiceScope scope = _factory.Services.CreateScope();
        return scope.ServiceProvider.GetRequiredService<IDeviceFingerprintService>();
    }

    /// <summary>
    /// Registers a user, verifies their email, logs them in, and returns
    /// the database session ID alongside the opaque session token.
    /// </summary>
    private async Task<(Guid SessionId, string SessionToken)> CreateAuthenticatedSessionAsync(string suffix)
    {
        string username = $"df_user_{suffix}";
        string email = $"df_{suffix}@test.example.com";
        const string Password = "SecurePassword123!";

        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/register",
            new { Username = username, Email = email, Password }, TestJsonOptions.SnakeCase);
        registerResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        // Verify email via the test notification provider.
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        (string _, string _, string body) = notifications.SentMessages
            .First(m => m.Recipient == email &&
                        m.Subject.Contains("Verify", StringComparison.OrdinalIgnoreCase));

        string verificationToken = ExtractToken(body);
        HttpResponseMessage verifyResponse = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/verify-email",
            new { Token = verificationToken }, TestJsonOptions.SnakeCase);
        verifyResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Log in to create a real session.
        HttpResponseMessage loginResponse = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/login",
            new { Username = username, Password }, TestJsonOptions.SnakeCase);
        loginResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument loginDoc = JsonDocument.Parse(await loginResponse.Content.ReadAsStringAsync());
        string sessionToken = loginDoc.RootElement.GetProperty("session_token").GetString()!;

        // Retrieve the session ID from the database by looking up the session hash.
        string sessionHash = Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(
                System.Text.Encoding.UTF8.GetBytes(sessionToken)));

        using IServiceScope scope = _factory.Services.CreateScope();
        ISessionStore sessionStore = scope.ServiceProvider.GetRequiredService<ISessionStore>();
        Core.Models.Session? session = await sessionStore.GetAsync(sessionHash, CancellationToken.None);
        session.Should().NotBeNull("session should exist after successful login");
        Guid sessionId = session!.Id;

        return (sessionId, sessionToken);
    }

    /// <summary>
    /// Extracts a <c>token=</c> query parameter value from an email body string.
    /// </summary>
    private static string ExtractToken(string body)
    {
        int tokenIndex = body.IndexOf("token=", StringComparison.Ordinal);
        if (tokenIndex < 0)
            throw new InvalidOperationException("Could not find token= in email body.");

        string tokenPart = body[(tokenIndex + "token=".Length)..];
        int endIndex = tokenPart.IndexOfAny([' ', '"', '\n', '\r', '<', '>']);
        return endIndex > 0 ? tokenPart[..endIndex] : tokenPart;
    }
}
