using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for passwordless authentication endpoints:
/// magic link (POST /api/v1/auth/magic-link/request, /verify) and
/// email OTP (POST /api/v1/auth/email-otp/send, /verify).
/// Covers tasks 5.08–5.11.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class PasswordlessTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _publicClient = null!;

    public PasswordlessTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    public async Task InitializeAsync()
    {
        _publicClient = _factory.CreatePublicClient();
        await Task.CompletedTask;
    }

    public Task DisposeAsync() => Task.CompletedTask;

    // ── Magic Link Tests ─────────────────────────────────────────────────

    [Fact]
    public async Task MagicLinkRequest_ValidEmail_Returns200()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string _, string _) = await RegisterVerifyAndLoginAsync(suffix);

        string email = $"test_{suffix}@test.example.com";

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/magic-link/request",
            new { Email = email }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        // Verify that a magic link email was dispatched
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        notifications.SentMessages.Should().Contain(m =>
            m.Recipient == email &&
            m.Body.Contains("magic", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task MagicLinkRequest_UnknownEmail_Returns200()
    {
        // Enumeration protection: unknown addresses must receive the same 200 response
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/magic-link/request",
            new { Email = "nobody_known@nowhere.example.com" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task MagicLinkRequest_EmptyEmail_ReturnsBadRequest()
    {
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/magic-link/request",
            new { Email = string.Empty }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task MagicLinkVerify_InvalidToken_Returns401()
    {
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/magic-link/verify",
            new { Token = "completely_invalid_magic_link_token_that_does_not_exist" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ── Email OTP Tests ──────────────────────────────────────────────────

    [Fact]
    public async Task EmailOtpSend_ValidEmail_Returns200()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string _, string _) = await RegisterVerifyAndLoginAsync(suffix);

        string email = $"test_{suffix}@test.example.com";

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/email-otp/send",
            new { Email = email }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        // Verify that an OTP email was dispatched containing a numeric code
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        notifications.SentMessages.Should().Contain(m =>
            m.Recipient == email &&
            (m.Subject.Contains("OTP", StringComparison.OrdinalIgnoreCase) ||
             m.Subject.Contains("code", StringComparison.OrdinalIgnoreCase) ||
             m.Body.Contains("code", StringComparison.OrdinalIgnoreCase)));
    }

    [Fact]
    public async Task EmailOtpSend_UnknownEmail_Returns200()
    {
        // Enumeration protection: the endpoint must not reveal whether an account exists
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/email-otp/send",
            new { Email = "ghost_user@nowhere.example.com" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task EmailOtpVerify_InvalidCode_Returns401()
    {
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/email-otp/verify",
            new
            {
                Email = "any_user@test.example.com",
                Code = "000000"
            }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task EmailOtpVerify_EmptyCode_ReturnsBadRequest()
    {
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/email-otp/verify",
            new
            {
                Email = "any_user@test.example.com",
                Code = string.Empty
            }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    /// <summary>
    /// Registers a new user, verifies their email via the notification provider,
    /// and logs them in. Returns the user ID and session token.
    /// </summary>
    private async Task<(string UserId, string SessionToken)> RegisterVerifyAndLoginAsync(string suffix)
    {
        // Register
        await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = $"test_{suffix}",
            Email = $"test_{suffix}@test.example.com",
            Password = "SecurePassword123!"
        }, TestJsonOptions.SnakeCase);

        // Get verification token from sent emails
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        (string _, string _, string verifyBody) = notifications.SentMessages
            .First(m =>
                m.Recipient == $"test_{suffix}@test.example.com" &&
                m.Subject.Contains("Verify", StringComparison.OrdinalIgnoreCase));

        string token = ExtractTokenFromUrl(verifyBody, "token=");

        // Verify email
        await _publicClient.PostAsJsonAsync("/api/v1/auth/verify-email", new { Token = token }, TestJsonOptions.SnakeCase);

        // Login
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
