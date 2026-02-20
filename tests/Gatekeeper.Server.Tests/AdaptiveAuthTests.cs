using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the adaptive authentication and risk scoring feature
/// (tasks 6.15–6.19).
///
/// The tests cover:
/// <list type="bullet">
///   <item>Risk assessment endpoint returns a valid response with score and factors.</item>
///   <item>A clean user (no prior data) receives a low risk score.</item>
///   <item>Admin listing of risk scores is accessible with admin API key.</item>
///   <item>Step-up requirement determination based on risk scoring.</item>
///   <item>Unauthenticated access to admin risk endpoint is denied.</item>
/// </list>
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class AdaptiveAuthTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _publicClient = null!;
    private HttpClient _adminClient = null!;

    /// <summary>
    /// Initialises a new instance of <see cref="AdaptiveAuthTests"/>.
    /// </summary>
    public AdaptiveAuthTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    /// <inheritdoc />
    public Task InitializeAsync()
    {
        _publicClient = _factory.CreatePublicClient();
        _adminClient = _factory.CreateAdminClient();
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task DisposeAsync() => Task.CompletedTask;

    // ── Risk Assessment Endpoint ─────────────────────────────────

    /// <summary>
    /// POST /api/v1/auth/risk/assess must return a valid risk assessment
    /// response with score, level, factors, and assessment ID.
    /// </summary>
    [Fact]
    public async Task RiskAssessment_Returns_Valid_Response()
    {
        // Act: assess risk with no user context (pre-auth scenario).
        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/risk/assess",
            new { }, TestJsonOptions.SnakeCase);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());

        JsonElement root = doc.RootElement;

        root.TryGetProperty("assessment_id", out JsonElement assessmentIdProp).Should().BeTrue();
        Guid.TryParse(assessmentIdProp.GetString(), out _).Should().BeTrue(
            "assessment_id must be a valid GUID");

        root.TryGetProperty("score", out JsonElement scoreProp).Should().BeTrue();
        int score = scoreProp.GetInt32();
        score.Should().BeInRange(0, 100, "score must be between 0 and 100");

        root.TryGetProperty("level", out JsonElement levelProp).Should().BeTrue();
        string level = levelProp.GetString()!;
        level.Should().BeOneOf("Low", "Medium", "High", "Critical");

        root.TryGetProperty("step_up_required", out _).Should().BeTrue();

        root.TryGetProperty("factors", out JsonElement factorsProp).Should().BeTrue();
        factorsProp.GetArrayLength().Should().BeGreaterThan(0,
            "at least one risk factor should be evaluated");
    }

    /// <summary>
    /// A risk assessment for a user with no prior login data should yield
    /// a low risk score (new user with clean history).
    /// </summary>
    [Fact]
    public async Task RiskAssessment_CleanUser_Returns_Low_Risk()
    {
        // Use a random user ID with no prior history.
        Guid userId = Guid.NewGuid();

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/risk/assess",
            new { user_id = userId, ip_address = "192.168.1.100", user_agent = "TestBrowser/1.0" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());

        JsonElement root = doc.RootElement;

        int score = root.GetProperty("score").GetInt32();
        string level = root.GetProperty("level").GetString()!;

        // A user with no prior data should score low.
        score.Should().BeLessThanOrEqualTo(25,
            "a user with no prior login history should have a low risk score");
        level.Should().Be("Low",
            "a clean user should be classified as Low risk");
    }

    // ── Admin Risk Scores Listing ────────────────────────────────

    /// <summary>
    /// GET /api/v1/admin/risk/scores must return paginated risk assessment results
    /// when called with admin credentials.
    /// </summary>
    [Fact]
    public async Task AdminRiskScores_Returns_Paginated_Results()
    {
        // Arrange: create a risk assessment first so there's data to list.
        HttpResponseMessage assessResponse = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/risk/assess",
            new { ip_address = "10.0.0.1" }, TestJsonOptions.SnakeCase);
        assessResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        // Act: list risk scores as admin.
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/risk/scores?page=1&page_size=10");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());

        JsonElement root = doc.RootElement;

        root.TryGetProperty("page", out JsonElement pageProp).Should().BeTrue();
        pageProp.GetInt32().Should().Be(1);

        root.TryGetProperty("page_size", out JsonElement pageSizeProp).Should().BeTrue();
        pageSizeProp.GetInt32().Should().Be(10);

        root.TryGetProperty("items", out JsonElement itemsProp).Should().BeTrue();
        itemsProp.GetArrayLength().Should().BeGreaterThan(0,
            "should contain at least one risk assessment");
    }

    /// <summary>
    /// GET /api/v1/admin/risk/scores without admin API key must return 401.
    /// </summary>
    [Fact]
    public async Task AdminRiskScores_Unauthenticated_Returns_401()
    {
        HttpResponseMessage response = await _publicClient.GetAsync(
            "/api/v1/admin/risk/scores");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ── Step-Up Authentication ───────────────────────────────────

    /// <summary>
    /// The adaptive auth service should determine that a clean user
    /// (low risk) does not require step-up authentication.
    /// </summary>
    [Fact]
    public async Task StepUp_NotRequired_For_LowRisk_User()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        IAdaptiveAuthService adaptiveAuth = scope.ServiceProvider
            .GetRequiredService<IAdaptiveAuthService>();

        Guid userId = Guid.NewGuid();

        bool requiresStepUp = await adaptiveAuth.RequiresStepUpAsync(
            new RiskAssessmentRequest
            {
                UserId = userId,
                IpAddress = "192.168.50.1",
                UserAgent = "CleanBrowser/2.0"
            },
            CancellationToken.None);

        requiresStepUp.Should().BeFalse(
            "a clean user with no prior suspicious activity should not require step-up");
    }

    /// <summary>
    /// Completing step-up for a valid assessment ID should succeed
    /// and update the record.
    /// </summary>
    [Fact]
    public async Task StepUp_Completion_Updates_Assessment()
    {
        // Arrange: create a risk assessment via the public endpoint.
        HttpResponseMessage assessResponse = await _publicClient.PostAsJsonAsync(
            "/api/v1/auth/risk/assess",
            new { ip_address = "172.16.0.1" }, TestJsonOptions.SnakeCase);
        assessResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument assessDoc = JsonDocument.Parse(
            await assessResponse.Content.ReadAsStringAsync());
        Guid assessmentId = Guid.Parse(
            assessDoc.RootElement.GetProperty("assessment_id").GetString()!);

        // Act: complete step-up via service.
        using IServiceScope scope = _factory.Services.CreateScope();
        IAdaptiveAuthService adaptiveAuth = scope.ServiceProvider
            .GetRequiredService<IAdaptiveAuthService>();

        // CompleteStepUpAsync should not throw for a valid assessment.
        Func<Task> act = () => adaptiveAuth.CompleteStepUpAsync(
            assessmentId, CancellationToken.None);
        await act.Should().NotThrowAsync();

        // Verify the assessment record was updated via admin listing.
        HttpResponseMessage listResponse = await _adminClient.GetAsync(
            "/api/v1/admin/risk/scores?page=1&page_size=50");
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument listDoc = JsonDocument.Parse(
            await listResponse.Content.ReadAsStringAsync());

        JsonElement items = listDoc.RootElement.GetProperty("items");
        bool found = false;
        foreach (JsonElement item in items.EnumerateArray())
        {
            string itemId = item.GetProperty("id").GetString()!;
            if (Guid.Parse(itemId) == assessmentId)
            {
                item.GetProperty("step_up_completed").GetBoolean().Should().BeTrue(
                    "step_up_completed should be true after calling CompleteStepUpAsync");
                found = true;
                break;
            }
        }

        found.Should().BeTrue("the assessment should appear in the admin listing");
    }
}
