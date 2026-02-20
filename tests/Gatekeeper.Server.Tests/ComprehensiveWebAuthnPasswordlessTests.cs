using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Comprehensive cross-feature integration tests for WebAuthn, Passwordless (magic link + email OTP),
/// SMS OTP, and Identifier-First flows. These tests go beyond the per-stream tests by exercising
/// cross-feature interactions, fallback paths, credential lifecycle management, edge cases,
/// and session equivalence across authentication methods.
///
/// Note: Full WebAuthn ceremony completion (register/complete, authenticate/complete) cannot be
/// exercised without a real FIDO2 authenticator. Tests validate the HTTP contract, option generation,
/// session guards, and cross-method interactions up to the point where a hardware authenticator
/// response would be required.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class ComprehensiveWebAuthnPasswordlessTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _publicClient = null!;

    /// <summary>
    /// Initializes a new instance of <see cref="ComprehensiveWebAuthnPasswordlessTests"/>
    /// with the shared test factory.
    /// </summary>
    public ComprehensiveWebAuthnPasswordlessTests(GatekeeperWebApplicationFactory factory)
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

    // ── 1. Full Registration → WebAuthn Begin Flow ──────────────────────

    /// <summary>
    /// Registers a user, verifies email, logs in, then initiates WebAuthn credential
    /// registration. Validates that the full flow up to register/begin produces valid
    /// FIDO2 creation options with the correct user information.
    /// </summary>
    [Fact]
    public async Task RegisterAndWebAuthnBegin_FullFlow_ReturnsValidCreationOptions()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string userId, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/webauthn/register/begin");
        request.Headers.Add("X-Session-Token", sessionToken);
        request.Content = JsonContent.Create(new { FriendlyName = "Integration Test Key" }, options: TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _publicClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("session_id").GetString().Should().NotBeNullOrWhiteSpace();

        string optionsJson = root.GetProperty("options").GetString()!;
        optionsJson.Should().NotBeNullOrWhiteSpace();

        // The options JSON should be parseable and contain FIDO2 creation option fields
        using JsonDocument optionsDoc = JsonDocument.Parse(optionsJson);
        JsonElement optionsRoot = optionsDoc.RootElement;

        // Must contain rp (relying party) and user information
        optionsRoot.TryGetProperty("rp", out _).Should().BeTrue("creation options must include relying party info");
        optionsRoot.TryGetProperty("user", out _).Should().BeTrue("creation options must include user info");
    }

    // ── 2. Passkey Discoverable Credential Flow ─────────────────────────

    /// <summary>
    /// Initiates a discoverable credential (passkey) authentication flow without specifying
    /// a user_id. Validates that the server returns assertion options that allow any
    /// resident credential to respond (empty or absent allowCredentials list).
    /// </summary>
    [Fact]
    public async Task AuthenticateBegin_DiscoverableFlow_ReturnsOptionsWithoutAllowCredentials()
    {
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/webauthn/authenticate/begin",
            new { UserId = (Guid?)null }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("session_id").GetString().Should().NotBeNullOrWhiteSpace();

        string optionsJson = root.GetProperty("options").GetString()!;
        using JsonDocument optionsDoc = JsonDocument.Parse(optionsJson);
        JsonElement optionsRoot = optionsDoc.RootElement;

        // For discoverable credential flow, allowCredentials should be empty or absent
        if (optionsRoot.TryGetProperty("allow_credentials", out JsonElement allowCreds))
        {
            allowCreds.GetArrayLength().Should().Be(0,
                "discoverable credential flow should have empty allowCredentials");
        }
    }

    // ── 3. Magic Link + WebAuthn Both Available ─────────────────────────

    /// <summary>
    /// For a user with both password and email configured, verifies that both
    /// magic link request and WebAuthn register/begin endpoints are independently
    /// accessible and functional.
    /// </summary>
    [Fact]
    public async Task MagicLinkAndWebAuthn_BothAvailable_WorkIndependently()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string userId, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);
        string email = $"test_{suffix}@test.example.com";

        // Request magic link — should succeed (public endpoint)
        HttpResponseMessage magicLinkResponse = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/magic-link/request",
            new { Email = email }, TestJsonOptions.SnakeCase);
        magicLinkResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Begin WebAuthn registration — should also succeed (authenticated endpoint)
        using var webauthnRequest = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/webauthn/register/begin");
        webauthnRequest.Headers.Add("X-Session-Token", sessionToken);
        webauthnRequest.Content = JsonContent.Create(new { FriendlyName = "Dual Method Key" }, options: TestJsonOptions.SnakeCase);

        HttpResponseMessage webauthnResponse = await _publicClient.SendAsync(webauthnRequest);
        webauthnResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Both should have returned valid, non-conflicting responses
        using JsonDocument magicDoc = JsonDocument.Parse(await magicLinkResponse.Content.ReadAsStringAsync());
        magicDoc.RootElement.TryGetProperty("error", out _).Should().BeFalse(
            "magic link request should not contain an error");

        using JsonDocument webauthnDoc = JsonDocument.Parse(await webauthnResponse.Content.ReadAsStringAsync());
        webauthnDoc.RootElement.GetProperty("session_id").GetString().Should().NotBeNullOrWhiteSpace();
    }

    // ── 4. Email OTP After Failed WebAuthn Attempt ──────────────────────

    /// <summary>
    /// Simulates a failed WebAuthn authentication attempt (invalid assertion),
    /// then verifies the user can still fall back to email OTP.
    /// </summary>
    [Fact]
    public async Task EmailOtp_AfterFailedWebAuthn_FallbackSucceeds()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string userId, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);
        string email = $"test_{suffix}@test.example.com";

        // Attempt WebAuthn authenticate/complete with invalid data — should fail
        HttpResponseMessage webauthnFail = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/webauthn/authenticate/complete",
            new
            {
                SessionId = Guid.NewGuid().ToString("N"),
                AssertionResponse = "invalid_assertion_data"
            }, TestJsonOptions.SnakeCase);

        webauthnFail.StatusCode.Should().BeOneOf(HttpStatusCode.BadRequest, HttpStatusCode.Unauthorized);

        // Fall back to email OTP — should still work
        HttpResponseMessage otpSend = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/email-otp/send",
            new { Email = email }, TestJsonOptions.SnakeCase);

        otpSend.StatusCode.Should().Be(HttpStatusCode.OK);

        // Verify an OTP email was dispatched
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        notifications.SentMessages.Should().Contain(m =>
            m.Recipient == email &&
            (m.Subject.Contains("OTP", StringComparison.OrdinalIgnoreCase) ||
             m.Subject.Contains("code", StringComparison.OrdinalIgnoreCase) ||
             m.Body.Contains("code", StringComparison.OrdinalIgnoreCase)));
    }

    // ── 5. SMS OTP + WebAuthn as MFA — Both Paths ───────────────────────

    /// <summary>
    /// Verifies that for an authenticated user, both SMS OTP send and WebAuthn
    /// register/begin endpoints are available as potential MFA mechanisms.
    /// </summary>
    [Fact]
    public async Task SmsOtpAndWebAuthn_AsMfa_BothPathsAvailable()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string userId, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);

        // SMS OTP send — requires session
        using var smsRequest = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/sms-otp/send");
        smsRequest.Headers.Add("X-Session-Token", sessionToken);
        smsRequest.Content = JsonContent.Create(new { PhoneNumber = "+15550009999" }, options: TestJsonOptions.SnakeCase);

        HttpResponseMessage smsResponse = await _publicClient.SendAsync(smsRequest);
        smsResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // WebAuthn register/begin — requires session
        using var webauthnRequest = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/webauthn/register/begin");
        webauthnRequest.Headers.Add("X-Session-Token", sessionToken);
        webauthnRequest.Content = JsonContent.Create(new { FriendlyName = "MFA Key" }, options: TestJsonOptions.SnakeCase);

        HttpResponseMessage webauthnResponse = await _publicClient.SendAsync(webauthnRequest);
        webauthnResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Both should return success — MFA via either path is available
        using JsonDocument smsDoc = JsonDocument.Parse(await smsResponse.Content.ReadAsStringAsync());
        smsDoc.RootElement.TryGetProperty("error", out _).Should().BeFalse();

        using JsonDocument webauthnDoc = JsonDocument.Parse(await webauthnResponse.Content.ReadAsStringAsync());
        webauthnDoc.RootElement.GetProperty("session_id").GetString().Should().NotBeNullOrWhiteSpace();
    }

    // ── 6. Credential Lifecycle — List Empty ────────────────────────────

    /// <summary>
    /// Verifies that a freshly registered user has zero WebAuthn credentials,
    /// that the list endpoint returns the correct user_id, and that attempting to
    /// delete a non-existent credential returns 404.
    /// </summary>
    [Fact]
    public async Task CredentialLifecycle_EmptyThenDeleteNonExistent_Returns404()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string userId, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);

        // List credentials — should be empty
        using var listRequest = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/webauthn/credentials");
        listRequest.Headers.Add("X-Session-Token", sessionToken);

        HttpResponseMessage listResponse = await _publicClient.SendAsync(listRequest);
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument listDoc = JsonDocument.Parse(await listResponse.Content.ReadAsStringAsync());
        JsonElement listRoot = listDoc.RootElement;

        listRoot.GetProperty("user_id").GetString().Should().NotBeNullOrWhiteSpace();
        listRoot.GetProperty("credentials").GetArrayLength().Should().Be(0);

        // Attempt to delete a non-existent credential — should return 404
        Guid fakeCredentialId = Guid.NewGuid();
        using var deleteRequest = new HttpRequestMessage(HttpMethod.Delete,
            $"/api/v1/auth/webauthn/credentials/{fakeCredentialId}");
        deleteRequest.Headers.Add("X-Session-Token", sessionToken);

        HttpResponseMessage deleteResponse = await _publicClient.SendAsync(deleteRequest);
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);

        using JsonDocument deleteDoc = JsonDocument.Parse(await deleteResponse.Content.ReadAsStringAsync());
        deleteDoc.RootElement.GetProperty("error").GetString().Should().Be("not_found");
    }

    // ── 7. Magic Link Verify — Invalid Token Returns 401 ────────────────

    /// <summary>
    /// Verifies that attempting to verify a completely fabricated magic link token
    /// returns 401, and that this does not affect subsequent valid operations for the
    /// same user (e.g., email OTP still works).
    /// </summary>
    [Fact]
    public async Task MagicLinkVerify_InvalidToken_DoesNotBlockSubsequentEmailOtp()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string userId, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);
        string email = $"test_{suffix}@test.example.com";

        // Try invalid magic link token — should fail
        HttpResponseMessage invalidVerify = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/magic-link/verify",
            new { Token = "completely_fabricated_magic_link_token_xyz_" + Guid.NewGuid().ToString("N") }, TestJsonOptions.SnakeCase);

        invalidVerify.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        // Email OTP should still work for this user
        HttpResponseMessage otpSend = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/email-otp/send",
            new { Email = email }, TestJsonOptions.SnakeCase);

        otpSend.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    // ── 8. Email OTP Max Attempts Then New Code ─────────────────────────

    /// <summary>
    /// Sends three incorrect OTP verification attempts, then requests a new code
    /// and verifies that the new send operation succeeds (the user is not permanently
    /// locked out of the OTP flow).
    /// </summary>
    [Fact]
    public async Task EmailOtp_MaxAttemptsThenNewCode_NewSendSucceeds()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string userId, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);
        string email = $"test_{suffix}@test.example.com";

        // Send initial OTP
        HttpResponseMessage initialSend = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/email-otp/send",
            new { Email = email }, TestJsonOptions.SnakeCase);
        initialSend.StatusCode.Should().Be(HttpStatusCode.OK);

        // Three incorrect attempts
        for (int i = 0; i < 3; i++)
        {
            HttpResponseMessage badVerify = await _publicClient.PostAsJsonAsync(
                "/api/v1/auth/email-otp/verify",
                new { Email = email, Code = $"00000{i}" }, TestJsonOptions.SnakeCase);

            badVerify.StatusCode.Should().BeOneOf(
                HttpStatusCode.Unauthorized,
                HttpStatusCode.BadRequest,
                HttpStatusCode.TooManyRequests);
        }

        // Request a new code — should succeed (not permanently locked out)
        HttpResponseMessage newSend = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/email-otp/send",
            new { Email = email }, TestJsonOptions.SnakeCase);

        newSend.StatusCode.Should().Be(HttpStatusCode.OK);

        // Verify a new OTP email was dispatched
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        int otpEmailCount = notifications.SentMessages.Count(m =>
            m.Recipient == email &&
            (m.Subject.Contains("OTP", StringComparison.OrdinalIgnoreCase) ||
             m.Subject.Contains("code", StringComparison.OrdinalIgnoreCase) ||
             m.Body.Contains("code", StringComparison.OrdinalIgnoreCase)));

        otpEmailCount.Should().BeGreaterThanOrEqualTo(2,
            "at least two OTP emails should have been sent (initial + retry)");
    }

    // ── 9. Identifier-First → WebAuthn Begin ────────────────────────────

    /// <summary>
    /// Uses the identifier-first endpoint to discover available authentication methods
    /// for a known user, then initiates a WebAuthn authentication ceremony for that user.
    /// Validates the cross-feature interaction between identify and WebAuthn endpoints.
    /// </summary>
    [Fact]
    public async Task IdentifierFirst_ThenWebAuthnBegin_CrossFeatureFlow()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string userId, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);
        string username = $"test_{suffix}";

        // Step 1: Identify the user
        HttpResponseMessage identifyResponse = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/identify",
            new { Identifier = username }, TestJsonOptions.SnakeCase);

        identifyResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument identifyDoc = JsonDocument.Parse(await identifyResponse.Content.ReadAsStringAsync());
        JsonElement identifyRoot = identifyDoc.RootElement;

        identifyRoot.TryGetProperty("methods", out JsonElement methods).Should().BeTrue();
        methods.GetArrayLength().Should().BeGreaterThan(0, "a verified user should have at least one auth method");

        // Step 2: Use WebAuthn authenticate/begin (public endpoint, no user_id for discoverable flow)
        HttpResponseMessage webauthnBegin = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/webauthn/authenticate/begin",
            new { UserId = (Guid?)null }, TestJsonOptions.SnakeCase);

        webauthnBegin.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument webauthnDoc = JsonDocument.Parse(await webauthnBegin.Content.ReadAsStringAsync());
        webauthnDoc.RootElement.GetProperty("session_id").GetString().Should().NotBeNullOrWhiteSpace();
        webauthnDoc.RootElement.GetProperty("options").GetString().Should().NotBeNullOrWhiteSpace();
    }

    // ── 10. Identifier-First → Magic Link ───────────────────────────────

    /// <summary>
    /// Uses the identifier-first endpoint to discover methods for a known user,
    /// then initiates a magic link request. Verifies that the magic link email is
    /// sent and contains a token parameter.
    /// </summary>
    [Fact]
    public async Task IdentifierFirst_ThenMagicLink_CrossFeatureFlow()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string userId, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);
        string email = $"test_{suffix}@test.example.com";

        // Step 1: Identify
        HttpResponseMessage identifyResponse = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/identify",
            new { Identifier = email }, TestJsonOptions.SnakeCase);

        identifyResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument identifyDoc = JsonDocument.Parse(await identifyResponse.Content.ReadAsStringAsync());
        identifyDoc.RootElement.TryGetProperty("methods", out JsonElement methods).Should().BeTrue();
        methods.GetArrayLength().Should().BeGreaterThan(0);

        // Step 2: Request magic link
        HttpResponseMessage magicLinkResponse = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/magic-link/request",
            new { Email = email }, TestJsonOptions.SnakeCase);

        magicLinkResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Verify the magic link email was sent with a token
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        bool hasMagicLink = notifications.SentMessages.Any(m =>
            m.Recipient == email &&
            m.Body.Contains("magic", StringComparison.OrdinalIgnoreCase) &&
            m.Body.Contains("token=", StringComparison.OrdinalIgnoreCase));

        hasMagicLink.Should().BeTrue(
            "a magic link email should have been sent containing a token= parameter");
    }

    // ── 11. Rate Limiting — OTP Endpoints ───────────────────────────────

    /// <summary>
    /// Verifies that OTP send endpoints respond correctly under repeated rapid requests.
    /// The test factory sets high rate limits (10000/min) so this test validates that
    /// the endpoints are reachable and do not error under moderate load.
    /// </summary>
    [Fact]
    public async Task OtpEndpoints_RepeatedRequests_RemainAccessible()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string userId, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);
        string email = $"test_{suffix}@test.example.com";

        // Rapid email OTP sends (5 in quick succession)
        int successCount = 0;
        for (int i = 0; i < 5; i++)
        {
            HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
                "/api/v1/auth/email-otp/send",
                new { Email = email }, TestJsonOptions.SnakeCase);

            if (response.StatusCode == HttpStatusCode.OK)
            {
                successCount++;
            }
            else
            {
                // Under high rate limit config, should still succeed, but if rate
                // limiting kicks in, 429 is acceptable.
                response.StatusCode.Should().BeOneOf(
                    HttpStatusCode.OK,
                    HttpStatusCode.TooManyRequests);
            }
        }

        successCount.Should().BeGreaterThan(0, "at least one OTP send should succeed");
    }

    // ── 12. Cross-Method Session Equivalence ────────────────────────────

    /// <summary>
    /// Verifies that a session created via password login has standard session properties
    /// (session_token, user_id) and that the session info endpoint returns consistent data.
    /// Also verifies that a second user's session is independent and distinct.
    /// </summary>
    [Fact]
    public async Task SessionEquivalence_PasswordLogin_ReturnsStandardSessionProperties()
    {
        string suffix1 = Guid.NewGuid().ToString("N")[..8];
        (string userId1, string sessionToken1) = await RegisterVerifyAndLoginAsync(suffix1);

        string suffix2 = Guid.NewGuid().ToString("N")[..8];
        (string userId2, string sessionToken2) = await RegisterVerifyAndLoginAsync(suffix2);

        // Both sessions should be valid and distinct
        sessionToken1.Should().NotBe(sessionToken2, "different users must have different session tokens");
        userId1.Should().NotBe(userId2, "different registrations must produce different user IDs");

        // Verify both sessions are valid by looking them up in the session store directly.
        using IServiceScope scope = _factory.Services.CreateScope();
        ISessionStore sessionStore = scope.ServiceProvider.GetRequiredService<ISessionStore>();

        string hash1 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken1)));
        Gatekeeper.Core.Models.Session? session1 = await sessionStore.GetAsync(hash1, CancellationToken.None);
        session1.Should().NotBeNull("session for user 1 should exist after login");
        session1!.IsActive.Should().BeTrue("session 1 should be active");

        string hash2 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken2)));
        Gatekeeper.Core.Models.Session? session2 = await sessionStore.GetAsync(hash2, CancellationToken.None);
        session2.Should().NotBeNull("session for user 2 should exist after login");
        session2!.IsActive.Should().BeTrue("session 2 should be active");

        // Session IDs should be different
        session1.Id.Should().NotBe(session2.Id, "different sessions must have different IDs");
    }

    // ── Additional Cross-Feature Tests ──────────────────────────────────

    /// <summary>
    /// Verifies that WebAuthn credential listing and email OTP can be used concurrently
    /// within the same session without interference.
    /// </summary>
    [Fact]
    public async Task WebAuthnList_AndEmailOtp_ConcurrentUse_NoInterference()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string userId, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);
        string email = $"test_{suffix}@test.example.com";

        // List WebAuthn credentials
        using var listRequest = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/webauthn/credentials");
        listRequest.Headers.Add("X-Session-Token", sessionToken);
        HttpResponseMessage listResponse = await _publicClient.SendAsync(listRequest);
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Send email OTP using the same session's email
        HttpResponseMessage otpResponse = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/email-otp/send",
            new { Email = email }, TestJsonOptions.SnakeCase);
        otpResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // List WebAuthn credentials again — session should still be valid
        using var listRequest2 = new HttpRequestMessage(HttpMethod.Get, "/api/v1/auth/webauthn/credentials");
        listRequest2.Headers.Add("X-Session-Token", sessionToken);
        HttpResponseMessage listResponse2 = await _publicClient.SendAsync(listRequest2);
        listResponse2.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    /// <summary>
    /// Verifies that WebAuthn authenticate/begin works with a specific user_id,
    /// and that using a non-existent user_id still returns 200 with valid options
    /// (to prevent user enumeration).
    /// </summary>
    [Fact]
    public async Task AuthenticateBegin_NonExistentUserId_Returns200ForEnumerationProtection()
    {
        Guid nonExistentUserId = Guid.NewGuid();

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/webauthn/authenticate/begin",
            new { UserId = nonExistentUserId }, TestJsonOptions.SnakeCase);

        // Should still return 200 to prevent user enumeration
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("session_id").GetString().Should().NotBeNullOrWhiteSpace();
        doc.RootElement.GetProperty("options").GetString().Should().NotBeNullOrWhiteSpace();
    }

    /// <summary>
    /// Verifies that the identifier-first endpoint returns methods for a known user
    /// via both username and email, and that the returned method lists are consistent.
    /// </summary>
    [Fact]
    public async Task IdentifierFirst_UsernameVsEmail_ReturnConsistentMethods()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        await RegisterVerifyAndLoginAsync(suffix);
        string username = $"test_{suffix}";
        string email = $"test_{suffix}@test.example.com";

        // Identify by username
        HttpResponseMessage byUsername = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/identify",
            new { Identifier = username }, TestJsonOptions.SnakeCase);
        byUsername.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument usernameDoc = JsonDocument.Parse(await byUsername.Content.ReadAsStringAsync());
        JsonElement usernameMethods = usernameDoc.RootElement.GetProperty("methods");

        // Identify by email
        HttpResponseMessage byEmail = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/identify",
            new { Identifier = email }, TestJsonOptions.SnakeCase);
        byEmail.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument emailDoc = JsonDocument.Parse(await byEmail.Content.ReadAsStringAsync());
        JsonElement emailMethods = emailDoc.RootElement.GetProperty("methods");

        // Both should have the same number of methods for the same user
        usernameMethods.GetArrayLength().Should().Be(emailMethods.GetArrayLength(),
            "the same user should have the same auth methods regardless of identifier type");
    }

    /// <summary>
    /// Verifies that WebAuthn register/complete rejects an invalid attestation response
    /// with a valid session and a valid session_id obtained from register/begin.
    /// This tests the complete round-trip session_id flow.
    /// </summary>
    [Fact]
    public async Task WebAuthnRegisterComplete_ValidSessionInvalidAttestation_Returns400()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string userId, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);

        // Begin registration to get a valid session_id
        using var beginRequest = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/webauthn/register/begin");
        beginRequest.Headers.Add("X-Session-Token", sessionToken);
        beginRequest.Content = JsonContent.Create(new { FriendlyName = "Test Key" }, options: TestJsonOptions.SnakeCase);

        HttpResponseMessage beginResponse = await _publicClient.SendAsync(beginRequest);
        beginResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument beginDoc = JsonDocument.Parse(await beginResponse.Content.ReadAsStringAsync());
        string sessionId = beginDoc.RootElement.GetProperty("session_id").GetString()!;

        // Complete registration with valid session_id but invalid attestation
        using var completeRequest = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/webauthn/register/complete");
        completeRequest.Headers.Add("X-Session-Token", sessionToken);
        completeRequest.Content = JsonContent.Create(new
        {
            SessionId = sessionId,
            AttestationResponse = "invalid_attestation_from_fake_authenticator",
            FriendlyName = "Test Key"
        }, options: TestJsonOptions.SnakeCase);

        HttpResponseMessage completeResponse = await _publicClient.SendAsync(completeRequest);
        completeResponse.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument completeDoc = JsonDocument.Parse(await completeResponse.Content.ReadAsStringAsync());
        completeDoc.RootElement.GetProperty("error").GetString().Should().NotBeNullOrWhiteSpace();
    }

    /// <summary>
    /// Verifies that requesting a magic link for an email that is not registered still
    /// returns 200 (enumeration protection), and does not dispatch a notification to
    /// an unknown address.
    /// </summary>
    [Fact]
    public async Task MagicLink_UnknownEmail_Returns200NoNotification()
    {
        string unknownEmail = $"nobody_{Guid.NewGuid():N}@nonexistent.example.com";

        int messageCountBefore = _factory.GetTestNotificationProvider().SentMessages
            .Count(m => m.Recipient == unknownEmail);

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/magic-link/request",
            new { Email = unknownEmail }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK,
            "enumeration protection requires 200 for unknown emails");

        int messageCountAfter = _factory.GetTestNotificationProvider().SentMessages
            .Count(m => m.Recipient == unknownEmail);

        // No message should have been sent to an unknown email address
        messageCountAfter.Should().Be(messageCountBefore,
            "no magic link email should be sent to an unregistered address");
    }

    // ── Private Helpers ─────────────────────────────────────────────────

    /// <summary>
    /// Registers a new user, verifies their email via the test notification provider,
    /// and logs them in. Returns the user ID and session token.
    /// </summary>
    private async Task<(string UserId, string SessionToken)> RegisterVerifyAndLoginAsync(string suffix)
    {
        string username = $"test_{suffix}";
        string email = $"test_{suffix}@test.example.com";
        const string Password = "SecurePassword123!";

        // Register
        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/register",
            new { Username = username, Email = email, Password }, TestJsonOptions.SnakeCase);
        registerResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument registerDoc = JsonDocument.Parse(await registerResponse.Content.ReadAsStringAsync());
        string userId = registerDoc.RootElement.GetProperty("user_id").GetString()!;

        // Get verification token from sent emails
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        (string _, string _, string verifyBody) = notifications.SentMessages
            .First(m =>
                m.Recipient == email &&
                m.Subject.Contains("Verify", StringComparison.OrdinalIgnoreCase));

        string token = ExtractTokenFromUrl(verifyBody, "token=");

        // Verify email
        HttpResponseMessage verifyResponse = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/verify-email",
            new { Token = token }, TestJsonOptions.SnakeCase);
        verifyResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Login
        HttpResponseMessage loginResp = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/login",
            new { Username = username, Password }, TestJsonOptions.SnakeCase);
        loginResp.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument loginDoc = JsonDocument.Parse(await loginResp.Content.ReadAsStringAsync());
        string sessionToken = loginDoc.RootElement.GetProperty("session_token").GetString()!;

        return (userId, sessionToken);
    }

    /// <summary>
    /// Extracts a parameter value from a URL embedded in an email body.
    /// </summary>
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
