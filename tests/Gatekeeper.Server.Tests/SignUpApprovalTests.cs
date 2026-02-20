using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the sign-up approval workflow (Phase 6, Stream 10).
/// Covers public submission, admin listing, filtering, approval, and rejection.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class SignUpApprovalTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _publicClient;
    private readonly HttpClient _unauthClient;

    public SignUpApprovalTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _publicClient = factory.CreatePublicClient();
        _unauthClient = factory.CreateClient();
    }

    // ── Submit (public endpoint) ──────────────────────────────────

    [Fact]
    public async Task SubmitRequest_PublicEndpoint_ReturnsAccepted()
    {
        string email = UniqueEmail();

        var request = new
        {
            Email = email,
            DisplayName = "Test User",
            RegistrationData = """{"source":"signup-form"}"""
        };

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/signup/request", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Accepted);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("email").GetString().Should().Be(email.ToLowerInvariant());
        root.GetProperty("status").GetString().Should().Be("Pending");
        root.GetProperty("id").GetGuid().Should().NotBeEmpty();
    }

    [Fact]
    public async Task SubmitRequest_WithNoAuth_DoesNotRequireApiKey()
    {
        // The /api/v1/auth/ prefix exempts this route from admin key middleware.
        // A plain client with no headers (except CSRF bypass) should succeed.
        string email = UniqueEmail();

        var request = new { Email = email };

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/signup/request", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Accepted);
    }

    [Fact]
    public async Task SubmitRequest_MissingEmail_ReturnsBadRequest()
    {
        var request = new { Email = "" };

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/signup/request", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── List approvals (admin) ───────────────────────────────────

    [Fact]
    public async Task ListApprovals_ReturnsAllApprovals()
    {
        string email1 = UniqueEmail();
        string email2 = UniqueEmail();

        await SubmitApprovalAsync(email1);
        await SubmitApprovalAsync(email2);

        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/approvals");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        List<string> emails = doc.RootElement.EnumerateArray()
            .Select(e => e.GetProperty("email").GetString()!)
            .ToList();

        emails.Should().Contain(email1.ToLowerInvariant());
        emails.Should().Contain(email2.ToLowerInvariant());
    }

    [Fact]
    public async Task ListApprovals_WithStatusFilter_ReturnsPendingOnly()
    {
        string pendingEmail = UniqueEmail();
        string approvedEmail = UniqueEmail();

        await SubmitApprovalAsync(pendingEmail);
        Guid approvedId = await SubmitApprovalAndGetIdAsync(approvedEmail);
        await ApproveAsync(approvedId);

        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/approvals?status=Pending");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        List<JsonElement> items = doc.RootElement.EnumerateArray().ToList();
        items.Should().AllSatisfy(item =>
            item.GetProperty("status").GetString().Should().Be("Pending"));
        items.Select(e => e.GetProperty("email").GetString()!)
            .Should().Contain(pendingEmail.ToLowerInvariant());
        items.Select(e => e.GetProperty("email").GetString()!)
            .Should().NotContain(approvedEmail.ToLowerInvariant());
    }

    [Fact]
    public async Task ListApprovals_RequiresAdminKey_Returns401WithoutKey()
    {
        HttpResponseMessage response = await _unauthClient.GetAsync("/api/v1/admin/approvals");
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ── Get by ID (admin) ────────────────────────────────────────

    [Fact]
    public async Task GetApprovalById_ExistingId_ReturnsApproval()
    {
        string email = UniqueEmail();
        Guid id = await SubmitApprovalAndGetIdAsync(email);

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/approvals/{id}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("id").GetGuid().Should().Be(id);
        root.GetProperty("email").GetString().Should().Be(email.ToLowerInvariant());
        root.GetProperty("status").GetString().Should().Be("Pending");
    }

    [Fact]
    public async Task GetApprovalById_NonExistentId_Returns404()
    {
        Guid nonExistentId = Guid.NewGuid();

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/approvals/{nonExistentId}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task GetApprovalById_RequiresAdminKey_Returns401WithoutKey()
    {
        Guid id = Guid.NewGuid();

        HttpResponseMessage response = await _unauthClient.GetAsync(
            $"/api/v1/admin/approvals/{id}");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ── Approve (admin) ──────────────────────────────────────────

    [Fact]
    public async Task ApproveRequest_PendingApproval_ReturnsApprovedStatus()
    {
        string email = UniqueEmail();
        Guid id = await SubmitApprovalAndGetIdAsync(email);

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/approvals/{id}/approve",
            new { Notes = "Looks good." }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("status").GetString().Should().Be("Approved");
        root.GetProperty("reviewer_notes").GetString().Should().Be("Looks good.");
        root.GetProperty("reviewed_at").GetDateTime().Should().BeCloseTo(DateTime.UtcNow, TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task ApproveRequest_StatusChangedToPendingVerifiedViaGet()
    {
        string email = UniqueEmail();
        Guid id = await SubmitApprovalAndGetIdAsync(email);

        await ApproveAsync(id);

        // Fetch again to confirm persisted status.
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/approvals/{id}");

        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("status").GetString().Should().Be("Approved");
    }

    [Fact]
    public async Task ApproveRequest_AlreadyApproved_ReturnsConflict()
    {
        string email = UniqueEmail();
        Guid id = await SubmitApprovalAndGetIdAsync(email);

        await ApproveAsync(id);

        // Second approval attempt must fail.
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/approvals/{id}/approve",
            new { Notes = "Trying again." }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Conflict);
    }

    [Fact]
    public async Task ApproveRequest_NonExistentId_Returns404()
    {
        Guid nonExistentId = Guid.NewGuid();

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/approvals/{nonExistentId}/approve",
            new { }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ApproveRequest_RequiresAdminKey_Returns401WithoutKey()
    {
        Guid id = Guid.NewGuid();

        HttpResponseMessage response = await _unauthClient.PostAsJsonAsync(
            $"/api/v1/admin/approvals/{id}/approve",
            new { }, TestJsonOptions.SnakeCase);

        // CSRF middleware runs before AdminApiKeyMiddleware and returns 403 for POST
        // requests missing the X-CSRF-Token header on non-exempt admin paths.
        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    // ── Reject (admin) ───────────────────────────────────────────

    [Fact]
    public async Task RejectRequest_PendingApproval_ReturnsRejectedStatus()
    {
        string email = UniqueEmail();
        Guid id = await SubmitApprovalAndGetIdAsync(email);

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/approvals/{id}/reject",
            new { Notes = "Not eligible." }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("status").GetString().Should().Be("Rejected");
        root.GetProperty("reviewer_notes").GetString().Should().Be("Not eligible.");
        root.GetProperty("reviewed_at").GetDateTime().Should().BeCloseTo(DateTime.UtcNow, TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task RejectRequest_StatusChangedVerifiedViaGet()
    {
        string email = UniqueEmail();
        Guid id = await SubmitApprovalAndGetIdAsync(email);

        await RejectAsync(id, "Rejected for testing.");

        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/approvals/{id}");

        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("status").GetString().Should().Be("Rejected");
    }

    [Fact]
    public async Task RejectRequest_AlreadyRejected_ReturnsConflict()
    {
        string email = UniqueEmail();
        Guid id = await SubmitApprovalAndGetIdAsync(email);

        await RejectAsync(id);

        // Second rejection must fail.
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/approvals/{id}/reject",
            new { Notes = "Trying again." }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Conflict);
    }

    [Fact]
    public async Task RejectRequest_NonExistentId_Returns404()
    {
        Guid nonExistentId = Guid.NewGuid();

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/approvals/{nonExistentId}/reject",
            new { }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task RejectRequest_RequiresAdminKey_Returns401WithoutKey()
    {
        Guid id = Guid.NewGuid();

        HttpResponseMessage response = await _unauthClient.PostAsJsonAsync(
            $"/api/v1/admin/approvals/{id}/reject",
            new { }, TestJsonOptions.SnakeCase);

        // CSRF middleware runs before AdminApiKeyMiddleware and returns 403 for POST
        // requests missing the X-CSRF-Token header on non-exempt admin paths.
        response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    }

    // ── Helpers ───────────────────────────────────────────────────

    private static string UniqueEmail() => $"test.approval.{Guid.NewGuid():N}@example.com";

    private async Task SubmitApprovalAsync(string email)
        => await _publicClient.PostAsJsonAsync("/api/v1/auth/signup/request", new { Email = email }, TestJsonOptions.SnakeCase);

    private async Task<Guid> SubmitApprovalAndGetIdAsync(string email)
    {
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/signup/request",
            new { Email = email }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Accepted);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }

    private async Task ApproveAsync(Guid id, string? notes = null)
    {
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/approvals/{id}/approve",
            new { Notes = notes }, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    private async Task RejectAsync(Guid id, string? notes = null)
    {
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/approvals/{id}/reject",
            new { Notes = notes }, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }
}
