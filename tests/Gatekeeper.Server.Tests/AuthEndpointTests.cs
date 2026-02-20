using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the public authentication endpoints:
/// POST /api/v1/auth/register, /login, /verify-email, /forgot-password, /reset-password.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class AuthEndpointTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _publicClient = null!;

    public AuthEndpointTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    public async Task InitializeAsync()
    {
        _publicClient = _factory.CreatePublicClient();
        await Task.CompletedTask;
    }

    public Task DisposeAsync() => Task.CompletedTask;

    // ── Registration Tests ──────────────────────────────────────────────

    [Fact]
    public async Task Register_ValidRequest_Returns201()
    {
        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = $"register_test_{uniqueSuffix}",
            Email = $"register_{uniqueSuffix}@test.example.com",
            Password = "SecurePassword123!",
            DisplayName = "Test User"
        }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("user_id").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("username").GetString().Should().StartWith("register_test_");
        root.GetProperty("status").GetString().Should().Be("PendingVerification");

        // Verify that a verification email was sent
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        notifications.SentMessages.Should().Contain(m =>
            m.Recipient == $"register_{uniqueSuffix}@test.example.com" &&
            m.Subject.Contains("Verify", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Register_ShortPassword_ReturnsBadRequest()
    {
        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = $"short_pw_{uniqueSuffix}",
            Email = $"short_pw_{uniqueSuffix}@test.example.com",
            Password = "short" // Below the 12-character minimum
        }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_request");
        doc.RootElement.GetProperty("error_description").GetString()
            .Should().Contain("Password");
    }

    [Fact]
    public async Task Register_DuplicateUsername_ReturnsConflict()
    {
        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];
        string username = $"dup_user_{uniqueSuffix}";
        string email1 = $"dup1_{uniqueSuffix}@test.example.com";
        string email2 = $"dup2_{uniqueSuffix}@test.example.com";

        // First registration should succeed
        HttpResponseMessage first = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email1,
            Password = "SecurePassword123!"
        }, TestJsonOptions.SnakeCase);
        first.StatusCode.Should().Be(HttpStatusCode.Created);

        // Second registration with same username should fail
        HttpResponseMessage second = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email2,
            Password = "SecurePassword123!"
        }, TestJsonOptions.SnakeCase);

        second.StatusCode.Should().Be(HttpStatusCode.Conflict);

        using JsonDocument doc = JsonDocument.Parse(await second.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("registration_failed");
    }

    // ── Login Tests ─────────────────────────────────────────────────────

    [Fact]
    public async Task Login_ValidCredentials_ReturnsSession()
    {
        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];
        string username = $"login_ok_{uniqueSuffix}";
        string password = "SecurePassword123!";
        string email = $"login_ok_{uniqueSuffix}@test.example.com";

        // Register
        await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password = password
        }, TestJsonOptions.SnakeCase);

        // Verify email
        await VerifyEmailForUserAsync(email);

        // Login
        HttpResponseMessage loginResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = username,
            Password = password
        }, TestJsonOptions.SnakeCase);

        loginResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await loginResponse.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("session_token").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("user_id").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task Login_InvalidPassword_ReturnsUnauthorized()
    {
        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];
        string username = $"login_fail_{uniqueSuffix}";
        string email = $"login_fail_{uniqueSuffix}@test.example.com";

        // Register and verify
        await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password = "SecurePassword123!"
        }, TestJsonOptions.SnakeCase);
        await VerifyEmailForUserAsync(email);

        // Login with wrong password
        HttpResponseMessage loginResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = username,
            Password = "WrongPassword456!"
        }, TestJsonOptions.SnakeCase);

        loginResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        using JsonDocument doc = JsonDocument.Parse(await loginResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_credentials");
    }

    [Fact]
    public async Task Login_PendingVerification_ReturnsError()
    {
        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];
        string username = $"login_pending_{uniqueSuffix}";
        string email = $"login_pending_{uniqueSuffix}@test.example.com";
        string password = "SecurePassword123!";

        // Register but do NOT verify email
        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password = password
        }, TestJsonOptions.SnakeCase);
        registerResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        // Try to login without email verification
        HttpResponseMessage loginResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = username,
            Password = password
        }, TestJsonOptions.SnakeCase);

        loginResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        using JsonDocument doc = JsonDocument.Parse(await loginResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("email_not_verified");
    }

    // ── Email Verification Tests ────────────────────────────────────────

    [Fact]
    public async Task VerifyEmail_ValidToken_ActivatesUser()
    {
        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];
        string username = $"verify_ok_{uniqueSuffix}";
        string email = $"verify_ok_{uniqueSuffix}@test.example.com";
        string password = "SecurePassword123!";

        // Register
        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password = password
        }, TestJsonOptions.SnakeCase);
        registerResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        // Extract token from email
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        (string _, string _, string body) = notifications.SentMessages
            .First(m => m.Recipient == email && m.Subject.Contains("Verify", StringComparison.OrdinalIgnoreCase));
        string verificationToken = ExtractTokenFromEmailBody(body);

        // Verify email
        HttpResponseMessage verifyResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/verify-email", new
        {
            Token = verificationToken
        }, TestJsonOptions.SnakeCase);

        verifyResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // User should now be able to login
        HttpResponseMessage loginResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = username,
            Password = password
        }, TestJsonOptions.SnakeCase);

        loginResponse.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task VerifyEmail_InvalidToken_ReturnsBadRequest()
    {
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync("/api/v1/auth/verify-email", new
        {
            Token = "completely_invalid_token_that_does_not_exist_in_the_database"
        }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("error").GetString().Should().Be("invalid_token");
    }

    // ── Forgot / Reset Password Tests ───────────────────────────────────

    [Fact]
    public async Task ForgotPassword_AlwaysReturns200()
    {
        // Even for a non-existent email, the endpoint should return 200 (enumeration protection)
        HttpResponseMessage responseNonExistent = await _publicClient.PostAsJsonAsync("/api/v1/auth/forgot-password", new
        {
            Email = "nonexistent_user@nowhere.example.com"
        }, TestJsonOptions.SnakeCase);
        responseNonExistent.StatusCode.Should().Be(HttpStatusCode.OK);

        // For an existing email, should also return 200
        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];
        string email = $"forgot_{uniqueSuffix}@test.example.com";

        await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = $"forgot_{uniqueSuffix}",
            Email = email,
            Password = "SecurePassword123!"
        }, TestJsonOptions.SnakeCase);

        HttpResponseMessage responseExisting = await _publicClient.PostAsJsonAsync("/api/v1/auth/forgot-password", new
        {
            Email = email
        }, TestJsonOptions.SnakeCase);
        responseExisting.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task ResetPassword_ValidToken_ChangesPassword()
    {
        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];
        string username = $"reset_ok_{uniqueSuffix}";
        string email = $"reset_ok_{uniqueSuffix}@test.example.com";
        string originalPassword = "SecurePassword123!";
        string newPassword = "NewSecurePassword456!";

        // Register and verify
        await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = email,
            Password = originalPassword
        }, TestJsonOptions.SnakeCase);
        await VerifyEmailForUserAsync(email);

        // Request password reset
        await _publicClient.PostAsJsonAsync("/api/v1/auth/forgot-password", new
        {
            Email = email
        }, TestJsonOptions.SnakeCase);

        // Extract reset token from email
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        (string _, string _, string body) = notifications.SentMessages
            .Last(m => m.Recipient == email && m.Subject.Contains("Reset", StringComparison.OrdinalIgnoreCase));
        string resetToken = ExtractTokenFromUrl(body, "token=");

        // Reset password
        HttpResponseMessage resetResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/reset-password", new
        {
            Token = resetToken,
            NewPassword = newPassword
        }, TestJsonOptions.SnakeCase);

        resetResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Login with old password should fail
        HttpResponseMessage oldPasswordLogin = await _publicClient.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = username,
            Password = originalPassword
        }, TestJsonOptions.SnakeCase);
        oldPasswordLogin.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        // Login with new password should succeed
        HttpResponseMessage newPasswordLogin = await _publicClient.PostAsJsonAsync("/api/v1/auth/login", new
        {
            Username = username,
            Password = newPassword
        }, TestJsonOptions.SnakeCase);
        newPasswordLogin.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    // ── Helpers ─────────────────────────────────────────────────────────

    private async Task VerifyEmailForUserAsync(string email)
    {
        TestNotificationProvider notifications = _factory.GetTestNotificationProvider();
        (string _, string _, string body) = notifications.SentMessages
            .First(m => m.Recipient == email && m.Subject.Contains("Verify", StringComparison.OrdinalIgnoreCase));
        string verificationToken = ExtractTokenFromEmailBody(body);

        HttpResponseMessage verifyResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/verify-email", new
        {
            Token = verificationToken
        }, TestJsonOptions.SnakeCase);
        verifyResponse.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    private static string ExtractTokenFromEmailBody(string body)
    {
        int tokenIndex = body.IndexOf("token=", StringComparison.Ordinal);
        if (tokenIndex < 0)
            throw new InvalidOperationException("Could not find token in email body.");

        string tokenPart = body[(tokenIndex + "token=".Length)..];
        int endIndex = tokenPart.IndexOfAny([' ', '"', '\n', '\r', '<', '>']);
        return endIndex > 0 ? tokenPart[..endIndex] : tokenPart;
    }

    private static string ExtractTokenFromUrl(string body, string paramName)
    {
        int tokenIndex = body.IndexOf(paramName, StringComparison.Ordinal);
        if (tokenIndex < 0)
            throw new InvalidOperationException($"Could not find {paramName} in email body.");

        string tokenPart = body[(tokenIndex + paramName.Length)..];
        int endIndex = tokenPart.IndexOfAny([' ', '"', '\n', '\r', '<', '>', '&']);
        return endIndex > 0 ? tokenPart[..endIndex] : tokenPart;
    }
}
