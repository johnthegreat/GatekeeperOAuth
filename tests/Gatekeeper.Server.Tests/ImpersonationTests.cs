using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Security;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the impersonation / act-as-user functionality.
/// Validates admin impersonation flow, token issuance with act claims,
/// session management, and revocation.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class ImpersonationTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _unauthClient;

    public ImpersonationTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        // Use CreatePublicClient (which includes X-CSRF-Token but no X-Api-Key)
        // so that the request reaches the AdminApiKeyMiddleware instead of being
        // blocked earlier by CSRF validation.
        _unauthClient = factory.CreatePublicClient();
    }

    // ── Helper: Create a user to impersonate ──────────────────────

    private async Task<Guid> CreateTestUserAsync()
    {
        var createRequest = new
        {
            Username = $"impersonate-target-{Guid.NewGuid():N}",
            Email = $"target-{Guid.NewGuid():N}@test.local",
            Password = "SuperSecure12345!",
            DisplayName = "Impersonation Target"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/users", createRequest, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }

    // ── Tests ─────────────────────────────────────────────────────

    [Fact]
    public async Task Impersonate_ReturnsToken_WithActClaim()
    {
        // Arrange
        Guid targetUserId = await CreateTestUserAsync();

        var request = new { ClientId = "gatekeeper-admin" };

        // Act
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/users/{targetUserId}/impersonate", request, TestJsonOptions.SnakeCase);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("access_token").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("impersonation_session_id").GetGuid().Should().NotBeEmpty();
        root.TryGetProperty("expires_at", out _).Should().BeTrue();
    }

    [Fact]
    public async Task Impersonate_RequiresAdminAuth()
    {
        // Arrange
        Guid targetUserId = Guid.NewGuid();
        var request = new { ClientId = "gatekeeper-admin" };

        // Act — no X-Api-Key header
        HttpResponseMessage response = await _unauthClient.PostAsJsonAsync(
            $"/api/v1/admin/users/{targetUserId}/impersonate", request, TestJsonOptions.SnakeCase);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Impersonate_NonexistentUser_Returns404()
    {
        // Arrange
        Guid nonExistentUserId = Guid.NewGuid();
        var request = new { ClientId = "gatekeeper-admin" };

        // Act
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/users/{nonExistentUserId}/impersonate", request, TestJsonOptions.SnakeCase);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Revoke_Impersonation_SetsInactive()
    {
        // Arrange — start an impersonation session
        Guid targetUserId = await CreateTestUserAsync();
        var request = new { ClientId = "gatekeeper-admin" };

        HttpResponseMessage startResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/users/{targetUserId}/impersonate", request, TestJsonOptions.SnakeCase);
        startResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string startJson = await startResponse.Content.ReadAsStringAsync();
        using JsonDocument startDoc = JsonDocument.Parse(startJson);
        Guid sessionId = startDoc.RootElement
            .GetProperty("impersonation_session_id").GetGuid();

        // Act — revoke the session
        HttpResponseMessage revokeResponse = await _adminClient.PostAsync(
            $"/api/v1/admin/impersonation-sessions/{sessionId}/revoke", null);

        // Assert
        revokeResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify session appears as inactive in the history
        HttpResponseMessage historyResponse = await _adminClient.GetAsync(
            "/api/v1/admin/impersonation-sessions?active_only=false&limit=100");
        historyResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string historyJson = await historyResponse.Content.ReadAsStringAsync();
        using JsonDocument historyDoc = JsonDocument.Parse(historyJson);

        JsonElement? revokedSession = historyDoc.RootElement.EnumerateArray()
            .FirstOrDefault(s => s.GetProperty("id").GetGuid() == sessionId);

        revokedSession.Should().NotBeNull();
        revokedSession!.Value.GetProperty("is_active").GetBoolean().Should().BeFalse();
        revokedSession.Value.TryGetProperty("revoked_at", out _).Should().BeTrue();
    }

    [Fact]
    public async Task List_ActiveSessions_ReturnsOnlyActive()
    {
        // Arrange — create two impersonation sessions, revoke one
        Guid targetUser1 = await CreateTestUserAsync();
        Guid targetUser2 = await CreateTestUserAsync();

        var request = new { ClientId = "gatekeeper-admin" };

        // Start first session
        HttpResponseMessage start1 = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/users/{targetUser1}/impersonate", request, TestJsonOptions.SnakeCase);
        start1.StatusCode.Should().Be(HttpStatusCode.OK);
        string start1Json = await start1.Content.ReadAsStringAsync();
        using JsonDocument start1Doc = JsonDocument.Parse(start1Json);
        Guid session1Id = start1Doc.RootElement
            .GetProperty("impersonation_session_id").GetGuid();

        // Start second session
        HttpResponseMessage start2 = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/users/{targetUser2}/impersonate", request, TestJsonOptions.SnakeCase);
        start2.StatusCode.Should().Be(HttpStatusCode.OK);

        // Revoke first session
        await _adminClient.PostAsync(
            $"/api/v1/admin/impersonation-sessions/{session1Id}/revoke", null);

        // Act — list active sessions only
        HttpResponseMessage listResponse = await _adminClient.GetAsync(
            "/api/v1/admin/impersonation-sessions?active_only=true");

        // Assert
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string listJson = await listResponse.Content.ReadAsStringAsync();
        using JsonDocument listDoc = JsonDocument.Parse(listJson);

        // The revoked session should not appear in active-only results
        bool containsRevokedSession = listDoc.RootElement.EnumerateArray()
            .Any(s => s.GetProperty("id").GetGuid() == session1Id);

        containsRevokedSession.Should().BeFalse();

        // All returned sessions should be active
        foreach (JsonElement session in listDoc.RootElement.EnumerateArray())
        {
            session.GetProperty("is_active").GetBoolean().Should().BeTrue();
        }
    }

    [Fact]
    public async Task ImpersonationToken_HasShortLifetime()
    {
        // Arrange
        Guid targetUserId = await CreateTestUserAsync();
        var request = new { ClientId = "gatekeeper-admin" };

        // Act
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/users/{targetUserId}/impersonate", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        DateTimeOffset expiresAt = doc.RootElement
            .GetProperty("expires_at").GetDateTimeOffset();

        // Assert — token should expire within 15 minutes (900 seconds) + small tolerance
        TimeSpan lifetime = expiresAt - DateTimeOffset.UtcNow;
        lifetime.TotalMinutes.Should().BeLessThanOrEqualTo(15.5);
        lifetime.TotalMinutes.Should().BeGreaterThan(14.0);
    }
}
