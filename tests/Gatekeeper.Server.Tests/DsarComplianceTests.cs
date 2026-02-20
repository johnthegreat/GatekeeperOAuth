using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for DSAR (Data Subject Access Requests) and Data Processing Agreements.
/// Covers tasks 6.37, 6.38, and 6.39.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class DsarComplianceTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _adminClient = null!;
    private HttpClient _publicClient = null!;

    private Guid _userId;
    private string _userEmail = null!;

    public DsarComplianceTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    public async Task InitializeAsync()
    {
        _adminClient = _factory.CreateAdminClient();
        _publicClient = _factory.CreatePublicClient();

        // Create a test user
        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];
        string username = $"dsaruser_{uniqueSuffix}";
        _userEmail = $"{username}@example.com";

        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = _userEmail,
            Password = "DsarTest123!@#",
            DisplayName = "DSAR Test User"
        }, TestJsonOptions.SnakeCase);
        registerResponse.EnsureSuccessStatusCode();

        using JsonDocument regDoc = JsonDocument.Parse(await registerResponse.Content.ReadAsStringAsync());
        _userId = Guid.Parse(regDoc.RootElement.GetProperty("user_id").GetString()!);

        // Activate user
        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
        User? user = db.Users.Find(_userId);
        if (user is not null)
        {
            user.EmailVerified = true;
            user.Status = UserStatus.Active;
            await db.SaveChangesAsync();
        }
    }

    public Task DisposeAsync() => Task.CompletedTask;

    // ── DSAR Tests (Task 6.37) ────────────────────────────────────────────

    [Fact]
    public async Task CreateDsar_ExportType_ReturnsPending()
    {
        // Act
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/users/{_userId}/dsar",
            new { Type = DataSubjectRequestType.Export, Notes = "User requested data export" }, TestJsonOptions.SnakeCase);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("type").GetString().Should().Be("Export");
        root.GetProperty("status").GetString().Should().Be("Pending");
        root.TryGetProperty("id", out _).Should().BeTrue();
    }

    [Fact]
    public async Task CreateDsar_DeleteType_ReturnsPending()
    {
        // Arrange - create a separate user for this test
        string suffix = Guid.NewGuid().ToString("N")[..8];
        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = $"deluser_{suffix}",
            Email = $"deluser_{suffix}@example.com",
            Password = "DeleteTest123!@#",
            DisplayName = "Delete Test User"
        }, TestJsonOptions.SnakeCase);
        registerResponse.EnsureSuccessStatusCode();
        using JsonDocument regDoc = JsonDocument.Parse(await registerResponse.Content.ReadAsStringAsync());
        Guid deleteUserId = Guid.Parse(regDoc.RootElement.GetProperty("user_id").GetString()!);

        // Act
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/users/{deleteUserId}/dsar",
            new { Type = DataSubjectRequestType.Delete, Notes = "Right to erasure" }, TestJsonOptions.SnakeCase);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Created);
        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("status").GetString().Should().Be("Pending");
        doc.RootElement.GetProperty("type").GetString().Should().Be("Delete");
    }

    [Fact]
    public async Task CreateDsar_NonExistentUser_ReturnsNotFound()
    {
        // Act
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/users/{Guid.NewGuid()}/dsar",
            new { Type = DataSubjectRequestType.Export }, TestJsonOptions.SnakeCase);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ProcessDsar_ExportType_CompletesWithResponseData()
    {
        // Arrange - create a DSAR
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/users/{_userId}/dsar",
            new { Type = DataSubjectRequestType.Export }, TestJsonOptions.SnakeCase);
        createResponse.EnsureSuccessStatusCode();

        using JsonDocument createDoc = JsonDocument.Parse(await createResponse.Content.ReadAsStringAsync());
        Guid dsarId = Guid.Parse(createDoc.RootElement.GetProperty("id").GetString()!);

        // Act - process the DSAR
        HttpResponseMessage processResponse = await _adminClient.PostAsync(
            $"/api/v1/admin/dsar/{dsarId}/process", null);

        // Assert
        processResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument doc = JsonDocument.Parse(await processResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("status").GetString().Should().Be("Completed");
        doc.RootElement.GetProperty("has_response_data").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task ProcessDsar_DeleteType_AnonymizesUser()
    {
        // Arrange - create a user and a Delete DSAR
        string suffix = Guid.NewGuid().ToString("N")[..8];
        string username = $"anonuser_{suffix}";
        HttpResponseMessage registerResponse = await _publicClient.PostAsJsonAsync("/api/v1/auth/register", new
        {
            Username = username,
            Email = $"{username}@example.com",
            Password = "AnonTest123!@#",
            DisplayName = "Anon Test User"
        }, TestJsonOptions.SnakeCase);
        registerResponse.EnsureSuccessStatusCode();
        using JsonDocument regDoc = JsonDocument.Parse(await registerResponse.Content.ReadAsStringAsync());
        Guid anonUserId = Guid.Parse(regDoc.RootElement.GetProperty("user_id").GetString()!);

        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/users/{anonUserId}/dsar",
            new { Type = DataSubjectRequestType.Delete }, TestJsonOptions.SnakeCase);
        createResponse.EnsureSuccessStatusCode();
        using JsonDocument createDoc = JsonDocument.Parse(await createResponse.Content.ReadAsStringAsync());
        Guid dsarId = Guid.Parse(createDoc.RootElement.GetProperty("id").GetString()!);

        // Act
        HttpResponseMessage processResponse = await _adminClient.PostAsync(
            $"/api/v1/admin/dsar/{dsarId}/process", null);

        // Assert
        processResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument doc = JsonDocument.Parse(await processResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("status").GetString().Should().Be("Completed");

        // Verify user is anonymized in DB
        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
        User? user = db.Users.Find(anonUserId);
        user.Should().NotBeNull();
        user!.Email.Should().NotBe($"{username}@example.com");
        user.Status.Should().Be(UserStatus.Deleted);
    }

    [Fact]
    public async Task ProcessDsar_AlreadyCompleted_ReturnsBadRequest()
    {
        // Arrange - create and process a DSAR
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/users/{_userId}/dsar",
            new { Type = DataSubjectRequestType.Rectify }, TestJsonOptions.SnakeCase);
        createResponse.EnsureSuccessStatusCode();
        using JsonDocument createDoc = JsonDocument.Parse(await createResponse.Content.ReadAsStringAsync());
        Guid dsarId = Guid.Parse(createDoc.RootElement.GetProperty("id").GetString()!);

        await _adminClient.PostAsync($"/api/v1/admin/dsar/{dsarId}/process", null);

        // Act - process again (should fail)
        HttpResponseMessage secondProcess = await _adminClient.PostAsync(
            $"/api/v1/admin/dsar/{dsarId}/process", null);

        // Assert
        secondProcess.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task ListDsars_ReturnsPagedResults()
    {
        // Arrange - create multiple DSARs for our user
        for (int i = 0; i < 3; i++)
        {
            await _adminClient.PostAsJsonAsync(
                $"/api/v1/users/{_userId}/dsar",
                new { Type = DataSubjectRequestType.Export, Notes = $"Batch request {i}" }, TestJsonOptions.SnakeCase);
        }

        // Act
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/dsar?page=1&pageSize=10");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.TryGetProperty("items", out JsonElement items).Should().BeTrue();
        items.GetArrayLength().Should().BeGreaterThan(0);
        root.GetProperty("page").GetInt32().Should().Be(1);
        root.GetProperty("page_size").GetInt32().Should().Be(10);
    }

    [Fact]
    public async Task ListDsars_FilterByStatus_ReturnsPendingOnly()
    {
        // Arrange - create a new DSAR that stays Pending
        await _adminClient.PostAsJsonAsync(
            $"/api/v1/users/{_userId}/dsar",
            new { Type = DataSubjectRequestType.Export, Notes = "Pending filter test" }, TestJsonOptions.SnakeCase);

        // Act
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/dsar?status=Pending&page=1&pageSize=20");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement items = doc.RootElement.GetProperty("items");

        foreach (JsonElement item in items.EnumerateArray())
        {
            item.GetProperty("status").GetString().Should().Be("Pending");
        }
    }

    [Fact]
    public async Task GetDsar_ValidId_ReturnsDsar()
    {
        // Arrange
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/users/{_userId}/dsar",
            new { Type = DataSubjectRequestType.Export }, TestJsonOptions.SnakeCase);
        createResponse.EnsureSuccessStatusCode();
        using JsonDocument createDoc = JsonDocument.Parse(await createResponse.Content.ReadAsStringAsync());
        Guid dsarId = Guid.Parse(createDoc.RootElement.GetProperty("id").GetString()!);

        // Act
        HttpResponseMessage getResponse = await _adminClient.GetAsync($"/api/v1/admin/dsar/{dsarId}");

        // Assert
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument doc = JsonDocument.Parse(await getResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("id").GetString().Should().Be(dsarId.ToString());
    }

    [Fact]
    public async Task GetDsar_NonExistentId_ReturnsNotFound()
    {
        // Act
        HttpResponseMessage response = await _adminClient.GetAsync($"/api/v1/admin/dsar/{Guid.NewGuid()}");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Auth Guard Tests ──────────────────────────────────────────────────

    [Fact]
    public async Task AdminDsarList_WithoutApiKey_ReturnsUnauthorized()
    {
        // Act
        HttpResponseMessage response = await _publicClient.GetAsync("/api/v1/admin/dsar");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task AdminDsarGet_WithoutApiKey_ReturnsUnauthorized()
    {
        // Act
        HttpResponseMessage response = await _publicClient.GetAsync($"/api/v1/admin/dsar/{Guid.NewGuid()}");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ── DPA Tests (Task 6.38) ─────────────────────────────────────────────

    [Fact]
    public async Task CreateDpa_ValidRequest_ReturnsCreated()
    {
        // Act
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/admin/dpa", new
        {
            Title = "Test Data Processing Agreement",
            Content = "# DPA Content\n\nThis is a test agreement.",
            Version = $"1.0-{Guid.NewGuid():N}",
            IsActive = true
        }, TestJsonOptions.SnakeCase);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Created);
        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;
        root.GetProperty("title").GetString().Should().Be("Test Data Processing Agreement");
        root.GetProperty("is_active").GetBoolean().Should().BeTrue();
        root.TryGetProperty("id", out _).Should().BeTrue();
    }

    [Fact]
    public async Task CreateDpa_MissingTitle_ReturnsBadRequest()
    {
        // Act
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/admin/dpa", new
        {
            Title = "",
            Content = "Some content",
            Version = "1.0"
        }, TestJsonOptions.SnakeCase);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task ListDpas_ReturnsAllAgreements()
    {
        // Arrange - create a DPA
        await _adminClient.PostAsJsonAsync("/api/v1/admin/dpa", new
        {
            Title = "List Test DPA",
            Content = "Content",
            Version = $"list-{Guid.NewGuid():N}",
            IsActive = false
        }, TestJsonOptions.SnakeCase);

        // Act
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/dpa");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetArrayLength().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task GetDpa_ValidId_ReturnsDpa()
    {
        // Arrange
        string version = $"get-{Guid.NewGuid():N}";
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync("/api/v1/admin/dpa", new
        {
            Title = "Get Test DPA",
            Content = "Content",
            Version = version,
            IsActive = true
        }, TestJsonOptions.SnakeCase);
        createResponse.EnsureSuccessStatusCode();
        using JsonDocument createDoc = JsonDocument.Parse(await createResponse.Content.ReadAsStringAsync());
        Guid dpaId = Guid.Parse(createDoc.RootElement.GetProperty("id").GetString()!);

        // Act
        HttpResponseMessage getResponse = await _adminClient.GetAsync($"/api/v1/admin/dpa/{dpaId}");

        // Assert
        getResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument doc = JsonDocument.Parse(await getResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("id").GetString().Should().Be(dpaId.ToString());
        doc.RootElement.GetProperty("version").GetString().Should().Be(version);
    }

    [Fact]
    public async Task GetDpa_NonExistentId_ReturnsNotFound()
    {
        // Act
        HttpResponseMessage response = await _adminClient.GetAsync($"/api/v1/admin/dpa/{Guid.NewGuid()}");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task UpdateDpa_ValidRequest_ReturnsUpdated()
    {
        // Arrange - create a DPA
        string version = $"upd-{Guid.NewGuid():N}";
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync("/api/v1/admin/dpa", new
        {
            Title = "Update Test DPA",
            Content = "Original content",
            Version = version,
            IsActive = false
        }, TestJsonOptions.SnakeCase);
        createResponse.EnsureSuccessStatusCode();
        using JsonDocument createDoc = JsonDocument.Parse(await createResponse.Content.ReadAsStringAsync());
        Guid dpaId = Guid.Parse(createDoc.RootElement.GetProperty("id").GetString()!);

        // Act
        HttpResponseMessage updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/dpa/{dpaId}",
            new { IsActive = true }, TestJsonOptions.SnakeCase);

        // Assert
        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument doc = JsonDocument.Parse(await updateResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("is_active").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task AcceptDpa_ValidRequest_RecordsAcceptance()
    {
        // Arrange - create a DPA
        string version = $"acc-{Guid.NewGuid():N}";
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync("/api/v1/admin/dpa", new
        {
            Title = "Accept Test DPA",
            Content = "You agree to our terms.",
            Version = version,
            IsActive = true
        }, TestJsonOptions.SnakeCase);
        createResponse.EnsureSuccessStatusCode();
        using JsonDocument createDoc = JsonDocument.Parse(await createResponse.Content.ReadAsStringAsync());
        Guid dpaId = Guid.Parse(createDoc.RootElement.GetProperty("id").GetString()!);

        // Act - user accepts DPA
        HttpResponseMessage acceptResponse = await _adminClient.PostAsJsonAsync(
            $"/api/v1/dpa/{dpaId}/accept",
            new { UserId = _userId }, TestJsonOptions.SnakeCase);

        // Assert
        acceptResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument doc = JsonDocument.Parse(await acceptResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("user_id").GetString().Should().Be(_userId.ToString());
        doc.RootElement.GetProperty("dpa_version").GetString().Should().Be(version);
    }

    [Fact]
    public async Task AcceptDpa_AcceptTwice_ReturnsConflict()
    {
        // Arrange - create a DPA
        string version = $"dup-{Guid.NewGuid():N}";
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync("/api/v1/admin/dpa", new
        {
            Title = "Duplicate Accept DPA",
            Content = "Content",
            Version = version,
            IsActive = true
        }, TestJsonOptions.SnakeCase);
        createResponse.EnsureSuccessStatusCode();
        using JsonDocument createDoc = JsonDocument.Parse(await createResponse.Content.ReadAsStringAsync());
        Guid dpaId = Guid.Parse(createDoc.RootElement.GetProperty("id").GetString()!);

        // Act - accept first time
        await _adminClient.PostAsJsonAsync($"/api/v1/dpa/{dpaId}/accept", new { UserId = _userId }, TestJsonOptions.SnakeCase);

        // Act - accept second time
        HttpResponseMessage secondAccept = await _adminClient.PostAsJsonAsync(
            $"/api/v1/dpa/{dpaId}/accept",
            new { UserId = _userId }, TestJsonOptions.SnakeCase);

        // Assert
        secondAccept.StatusCode.Should().Be(HttpStatusCode.Conflict);
    }

    [Fact]
    public async Task CheckAcceptance_AfterAccepting_ReturnsAccepted()
    {
        // Arrange - create and accept a DPA
        string version = $"chk-{Guid.NewGuid():N}";
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync("/api/v1/admin/dpa", new
        {
            Title = "Check Acceptance DPA",
            Content = "Content",
            Version = version,
            IsActive = true
        }, TestJsonOptions.SnakeCase);
        createResponse.EnsureSuccessStatusCode();
        using JsonDocument createDoc = JsonDocument.Parse(await createResponse.Content.ReadAsStringAsync());
        Guid dpaId = Guid.Parse(createDoc.RootElement.GetProperty("id").GetString()!);

        await _adminClient.PostAsJsonAsync($"/api/v1/dpa/{dpaId}/accept", new { UserId = _userId }, TestJsonOptions.SnakeCase);

        // Act - check acceptance
        HttpResponseMessage checkResponse = await _adminClient.GetAsync(
            $"/api/v1/dpa/{dpaId}/acceptance?userId={_userId}");

        // Assert
        checkResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument doc = JsonDocument.Parse(await checkResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("accepted").GetBoolean().Should().BeTrue();
        doc.RootElement.GetProperty("dpa_version").GetString().Should().Be(version);
    }

    [Fact]
    public async Task CheckAcceptance_BeforeAccepting_ReturnsNotAccepted()
    {
        // Arrange - create a DPA but do NOT accept
        string version = $"nochk-{Guid.NewGuid():N}";
        HttpResponseMessage createResponse = await _adminClient.PostAsJsonAsync("/api/v1/admin/dpa", new
        {
            Title = "No Accept DPA",
            Content = "Content",
            Version = version,
            IsActive = true
        }, TestJsonOptions.SnakeCase);
        createResponse.EnsureSuccessStatusCode();
        using JsonDocument createDoc = JsonDocument.Parse(await createResponse.Content.ReadAsStringAsync());
        Guid dpaId = Guid.Parse(createDoc.RootElement.GetProperty("id").GetString()!);

        // Act
        HttpResponseMessage checkResponse = await _adminClient.GetAsync(
            $"/api/v1/dpa/{dpaId}/acceptance?userId={_userId}");

        // Assert
        checkResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        using JsonDocument doc = JsonDocument.Parse(await checkResponse.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("accepted").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task AdminDpaList_WithoutApiKey_ReturnsUnauthorized()
    {
        // Act
        HttpResponseMessage response = await _publicClient.GetAsync("/api/v1/admin/dpa");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }
}
