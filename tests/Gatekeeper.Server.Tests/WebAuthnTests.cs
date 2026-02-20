using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the WebAuthn/FIDO2 endpoints under /api/v1/auth/webauthn/.
///
/// These tests cover the observable HTTP contract of each endpoint. Full ceremony
/// verification (register/complete and authenticate/complete) cannot be exercised in
/// integration tests because a valid AuthenticatorAttestationRawResponse and
/// AuthenticatorAssertionRawResponse can only be produced by a real FIDO2 authenticator.
/// Tests therefore validate:
///   - Authentication/authorisation guards (401 without a session token).
///   - Request validation (400 for missing or malformed fields).
///   - Happy-path option generation for begin endpoints (200 with session_id + options).
///   - Credential management guards and 404 behaviour for non-existent credentials.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class WebAuthnTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _publicClient = null!;

    /// <summary>
    /// Initializes a new instance of <see cref="WebAuthnTests"/> with the shared factory.
    /// </summary>
    public WebAuthnTests(GatekeeperWebApplicationFactory factory)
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

    // ── Registration — Begin ─────────────────────────────────────────────

    /// <summary>
    /// POST register/begin without an X-Session-Token header must return 401.
    /// </summary>
    [Fact]
    public async Task RegisterBegin_WithoutSession_Returns401()
    {
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/webauthn/register/begin",
            new { FriendlyName = (string?)null }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_session");
    }

    /// <summary>
    /// POST register/begin with a valid session must return 200, a non-empty session_id,
    /// and a non-empty options JSON string suitable for passing to
    /// <c>navigator.credentials.create()</c>.
    /// </summary>
    [Fact]
    public async Task RegisterBegin_WithValidSession_Returns200WithOptions()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string sessionToken = await RegisterVerifyAndLoginAsync(_publicClient, suffix);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/webauthn/register/begin");
        request.Headers.Add("X-Session-Token", sessionToken);
        request.Content = JsonContent.Create(new { FriendlyName = "My passkey" }, options: TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _publicClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("session_id").GetString().Should().NotBeNullOrWhiteSpace();
        root.GetProperty("options").GetString().Should().NotBeNullOrWhiteSpace();
    }

    // ── Registration — Complete ──────────────────────────────────────────

    /// <summary>
    /// POST register/complete without an X-Session-Token header must return 401.
    /// </summary>
    [Fact]
    public async Task RegisterComplete_WithoutSession_Returns401()
    {
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/webauthn/register/complete",
            new
            {
                SessionId = Guid.NewGuid().ToString(),
                AttestationResponse = "fake_attestation",
                FriendlyName = (string?)null
            }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_session");
    }

    /// <summary>
    /// POST register/complete with a valid session but an invalid (non-existent) session_id
    /// must return 400 because the ceremony cannot be found or validated.
    /// </summary>
    [Fact]
    public async Task RegisterComplete_InvalidSessionId_Returns400()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string sessionToken = await RegisterVerifyAndLoginAsync(_publicClient, suffix);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/webauthn/register/complete");
        request.Headers.Add("X-Session-Token", sessionToken);
        request.Content = JsonContent.Create(new
        {
            SessionId = Guid.NewGuid().ToString("N"),
            AttestationResponse = "invalid_attestation_cannot_be_verified",
            FriendlyName = (string?)null
        }, options: TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _publicClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().NotBeNullOrWhiteSpace();
    }

    // ── Authentication — Begin ───────────────────────────────────────────

    /// <summary>
    /// POST authenticate/begin is a public endpoint. Calling it without a user_id
    /// initiates a discoverable (passkey) flow and must return 200 with a session_id
    /// and options JSON.
    /// </summary>
    [Fact]
    public async Task AuthenticateBegin_Public_Returns200WithOptions()
    {
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/webauthn/authenticate/begin",
            new { UserId = (Guid?)null }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("session_id").GetString().Should().NotBeNullOrWhiteSpace();
        root.GetProperty("options").GetString().Should().NotBeNullOrWhiteSpace();
    }

    /// <summary>
    /// POST authenticate/begin with a user_id scopes the ceremony to that user's
    /// credentials. Must return 200 with a session_id and options JSON.
    /// </summary>
    [Fact]
    public async Task AuthenticateBegin_WithUserId_Returns200()
    {
        // Register a user so the user_id exists in the system.
        string suffix = Guid.NewGuid().ToString("N")[..8];
        Guid userId = await RegisterAndGetUserIdAsync(_publicClient, suffix);

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/webauthn/authenticate/begin",
            new { UserId = userId }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("session_id").GetString().Should().NotBeNullOrWhiteSpace();
        root.GetProperty("options").GetString().Should().NotBeNullOrWhiteSpace();
    }

    // ── Authentication — Complete ────────────────────────────────────────

    /// <summary>
    /// POST authenticate/complete with a missing or invalid session_id must return 400
    /// because the ceremony state cannot be found.
    /// </summary>
    [Fact]
    public async Task AuthenticateComplete_InvalidSession_Returns400()
    {
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/webauthn/authenticate/complete",
            new
            {
                SessionId = Guid.NewGuid().ToString("N"),
                AssertionResponse = "invalid_assertion_cannot_be_verified"
            }, TestJsonOptions.SnakeCase);

        // The controller returns 400 (invalid_request) when session_id/assertion_response
        // are present but malformed, or 401 (webauthn_error) when verification fails.
        response.StatusCode.Should().BeOneOf(
            HttpStatusCode.BadRequest,
            HttpStatusCode.Unauthorized);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().NotBeNullOrWhiteSpace();
    }

    // ── Credential Management — List ─────────────────────────────────────

    /// <summary>
    /// GET credentials without an X-Session-Token header must return 401.
    /// </summary>
    [Fact]
    public async Task ListCredentials_WithoutSession_Returns401()
    {
        HttpResponseMessage response = await _publicClient.GetAsync(
            "/api/v1/auth/webauthn/credentials");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_session");
    }

    /// <summary>
    /// GET credentials with a valid session for a user who has not registered any
    /// WebAuthn credentials must return 200 with an empty credentials array.
    /// </summary>
    [Fact]
    public async Task ListCredentials_WithValidSession_ReturnsEmptyList()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string sessionToken = await RegisterVerifyAndLoginAsync(_publicClient, suffix);

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/webauthn/credentials");
        request.Headers.Add("X-Session-Token", sessionToken);

        HttpResponseMessage response = await _publicClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("user_id").GetString().Should().NotBeNullOrWhiteSpace();

        JsonElement credentialsElement = root.GetProperty("credentials");
        credentialsElement.ValueKind.Should().Be(JsonValueKind.Array);
        credentialsElement.GetArrayLength().Should().Be(0);
    }

    // ── Credential Management — Delete ───────────────────────────────────

    /// <summary>
    /// DELETE credentials/{id} without an X-Session-Token header must return 401.
    /// </summary>
    [Fact]
    public async Task DeleteCredential_WithoutSession_Returns401()
    {
        Guid credentialId = Guid.NewGuid();

        HttpResponseMessage response = await _publicClient.DeleteAsync(
            $"/api/v1/auth/webauthn/credentials/{credentialId}");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_session");
    }

    /// <summary>
    /// DELETE credentials/{id} with a valid session but a non-existent credential ID
    /// must return 404.
    /// </summary>
    [Fact]
    public async Task DeleteCredential_NonExistent_Returns404()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string sessionToken = await RegisterVerifyAndLoginAsync(_publicClient, suffix);

        Guid nonExistentId = Guid.NewGuid();

        using var request = new HttpRequestMessage(HttpMethod.Delete,
            $"/api/v1/auth/webauthn/credentials/{nonExistentId}");
        request.Headers.Add("X-Session-Token", sessionToken);

        HttpResponseMessage response = await _publicClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("not_found");
    }

    // ── Credential Management — Rename ───────────────────────────────────

    /// <summary>
    /// PUT credentials/{id} without an X-Session-Token header must return 401.
    /// </summary>
    [Fact]
    public async Task RenameCredential_WithoutSession_Returns401()
    {
        Guid credentialId = Guid.NewGuid();

        HttpResponseMessage response = await _publicClient.PutAsJsonAsync(
            $"/api/v1/auth/webauthn/credentials/{credentialId}",
            new { FriendlyName = "New Name" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_session");
    }

    // ── Private Helpers ──────────────────────────────────────────────────

    /// <summary>
    /// Registers a new user, verifies their email via the test notification provider,
    /// logs them in, and returns the session token for use in subsequent requests.
    /// </summary>
    private async Task<string> RegisterVerifyAndLoginAsync(HttpClient client, string suffix)
    {
        string username = $"wa_user_{suffix}";
        string email = $"wa_{suffix}@test.example.com";
        const string Password = "SecurePassword123!";

        HttpResponseMessage registerResponse = await client.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password
        }, TestJsonOptions.SnakeCase);
        registerResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        await VerifyEmailAsync(email);

        HttpResponseMessage loginResponse = await client.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = username,
            Password
        }, TestJsonOptions.SnakeCase);
        loginResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument loginDoc = JsonDocument.Parse(await loginResponse.Content.ReadAsStringAsync());
        return loginDoc.RootElement.GetProperty("session_token").GetString()!;
    }

    /// <summary>
    /// Registers a new user without verifying or logging in, and returns the user's ID.
    /// Useful when a test only needs a valid user_id in the system.
    /// </summary>
    private async Task<Guid> RegisterAndGetUserIdAsync(HttpClient client, string suffix)
    {
        string username = $"wa_uid_{suffix}";
        string email = $"wa_uid_{suffix}@test.example.com";

        HttpResponseMessage registerResponse = await client.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password = "SecurePassword123!"
        }, TestJsonOptions.SnakeCase);
        registerResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument doc = JsonDocument.Parse(await registerResponse.Content.ReadAsStringAsync());
        return Guid.Parse(doc.RootElement.GetProperty("user_id").GetString()!);
    }

    /// <summary>
    /// Completes email verification for the given address by extracting the verification
    /// token from the test notification provider's captured messages and posting it to the
    /// verify-email endpoint.
    /// </summary>
    private async Task VerifyEmailAsync(string email)
    {
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();

        (string _, string _, string body) = notifications.SentMessages
            .First(m => m.Recipient == email &&
                        m.Subject.Contains("Verify", StringComparison.OrdinalIgnoreCase));

        string verificationToken = ExtractTokenFromEmailBody(body);

        HttpResponseMessage verifyResponse = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/verify-email",
            new { Token = verificationToken }, TestJsonOptions.SnakeCase);

        verifyResponse.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    /// <summary>
    /// Extracts a <c>token=</c> query parameter value from an email body string.
    /// </summary>
    private static string ExtractTokenFromEmailBody(string body)
    {
        int tokenIndex = body.IndexOf("token=", StringComparison.Ordinal);
        if (tokenIndex < 0)
            throw new InvalidOperationException("Could not find token= in email body.");

        string tokenPart = body[(tokenIndex + "token=".Length)..];
        int endIndex = tokenPart.IndexOfAny([' ', '"', '\n', '\r', '<', '>']);
        return endIndex > 0 ? tokenPart[..endIndex] : tokenPart;
    }
}
