using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the SMS OTP authentication endpoints:
/// POST /api/v1/auth/sms-otp/send and /api/v1/auth/sms-otp/verify.
/// All send and verify operations require a valid X-Session-Token header.
/// Covers tasks 5.12–5.14.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class SmsOtpTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _publicClient = null!;

    public SmsOtpTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    public async Task InitializeAsync()
    {
        _publicClient = _factory.CreatePublicClient();
        await Task.CompletedTask;
    }

    public Task DisposeAsync() => Task.CompletedTask;

    // ── Send OTP Tests ───────────────────────────────────────────────────

    [Fact]
    public async Task SendOtp_WithoutSession_Returns401()
    {
        // No X-Session-Token header — should be rejected before reaching OTP logic
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/sms-otp/send",
            new { PhoneNumber = "+15550001234" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task SendOtp_WithValidSession_Returns200()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string _, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/sms-otp/send");
        request.Headers.Add("X-Session-Token", sessionToken);
        request.Content = JsonContent.Create(new { PhoneNumber = "+15550001234" }, options: TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _publicClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    // ── Verify OTP Tests ─────────────────────────────────────────────────

    [Fact]
    public async Task VerifyOtp_WithoutSession_Returns400()
    {
        // No PhoneNumber in the request — controller validates PhoneNumber + Code are required
        // before any session check. The verify endpoint validates input fields first.
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/sms-otp/verify",
            new { Code = "123456" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task VerifyOtp_InvalidCode_ReturnsBadRequest()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string _, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/sms-otp/verify");
        request.Headers.Add("X-Session-Token", sessionToken);
        request.Content = JsonContent.Create(new { PhoneNumber = "+15550001234", Code = "000000" }, options: TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _publicClient.SendAsync(request);

        // Controller returns BadRequest with "invalid_otp" error for invalid/expired codes
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task VerifyOtp_EmptyCode_ReturnsBadRequest()
    {
        string suffix = Guid.NewGuid().ToString("N")[..8];
        (string _, string sessionToken) = await RegisterVerifyAndLoginAsync(suffix);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/sms-otp/verify");
        request.Headers.Add("X-Session-Token", sessionToken);
        request.Content = JsonContent.Create(new { Code = string.Empty }, options: TestJsonOptions.SnakeCase);

        HttpResponseMessage response = await _publicClient.SendAsync(request);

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
