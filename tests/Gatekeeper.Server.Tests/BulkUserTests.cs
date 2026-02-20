using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for bulk user export and import operations.
/// Validates CSV / JSON export format, import happy path, duplicate detection,
/// dry-run mode, hash format validation, and cursor-based pagination.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class BulkUserTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _unauthClient;

    public BulkUserTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _unauthClient = factory.CreateClient();
    }

    // ── Helpers ────────────────────────────────────────────────────

    private async Task<Guid> CreateTestUserAsync(
        string? email = null,
        string? username = null)
    {
        string uniqueSuffix = Guid.NewGuid().ToString("N")[..8];
        var request = new
        {
            Username = username ?? $"bulkuser_{uniqueSuffix}",
            Email = email ?? $"bulk_{uniqueSuffix}@test.local",
            Password = "SuperSecure12345!",
            DisplayName = "Bulk Test User"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/users", request, TestJsonOptions.SnakeCase);
        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }

    private static MultipartFormDataContent BuildCsvPayload(string csvContent)
    {
        MultipartFormDataContent form = new();
        StringContent fileContent = new(csvContent, Encoding.UTF8, "text/csv");
        form.Add(fileContent, "file", "import.csv");
        return form;
    }

    private static MultipartFormDataContent BuildJsonPayload(string jsonContent)
    {
        MultipartFormDataContent form = new();
        StringContent fileContent = new(jsonContent, Encoding.UTF8, "application/json");
        form.Add(fileContent, "file", "import.json");
        return form;
    }

    // ── Export: CSV format ─────────────────────────────────────────

    [Fact]
    public async Task Export_Csv_ReturnsCorrectHeaders()
    {
        // Arrange — seed at least one user so the export is non-empty.
        await CreateTestUserAsync();

        // Act
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/users/export?format=csv&pageSize=10");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        response.Content.Headers.ContentType!.MediaType.Should().Be("text/csv");
        response.Content.Headers.Contains("Content-Disposition").Should().BeTrue();

        string body = await response.Content.ReadAsStringAsync();
        string[] lines = body.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        lines.Length.Should().BeGreaterThan(0, "there should be at least a header row");

        // Verify header row contains expected safe columns.
        string header = lines[0].ToLowerInvariant();
        header.Should().Contain("id");
        header.Should().Contain("email");
        header.Should().Contain("username");
        header.Should().Contain("is_active");
        header.Should().Contain("created_at");
    }

    [Fact]
    public async Task Export_Csv_DoesNotContainPasswordHashOrSecrets()
    {
        // Arrange
        await CreateTestUserAsync();

        // Act
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/users/export?format=csv");
        string body = await response.Content.ReadAsStringAsync();

        // Assert — sensitive fields must not appear in any form.
        body.ToLowerInvariant().Should().NotContain("password_hash");
        body.Should().NotContain("$argon2id$");
        body.Should().NotContain("$2a$");   // bcrypt prefix
        body.Should().NotContain("client_secret");
    }

    // ── Export: JSON format ────────────────────────────────────────

    [Fact]
    public async Task Export_Json_ReturnsValidJsonWithData()
    {
        // Arrange
        await CreateTestUserAsync();

        // Act
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/users/export?format=json&pageSize=10");

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        response.Content.Headers.ContentType!.MediaType.Should().Be("application/json");

        string body = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(body);

        doc.RootElement.TryGetProperty("data", out JsonElement dataArray).Should().BeTrue();
        dataArray.ValueKind.Should().Be(JsonValueKind.Array);
        dataArray.GetArrayLength().Should().BeGreaterThan(0);

        JsonElement firstUser = dataArray[0];
        firstUser.TryGetProperty("id", out _).Should().BeTrue();
        firstUser.TryGetProperty("email", out _).Should().BeTrue();
        firstUser.TryGetProperty("username", out _).Should().BeTrue();
        firstUser.TryGetProperty("is_active", out _).Should().BeTrue();
        firstUser.TryGetProperty("created_at", out _).Should().BeTrue();
    }

    [Fact]
    public async Task Export_Json_DoesNotContainPasswordHashOrSecrets()
    {
        // Arrange
        await CreateTestUserAsync();

        // Act
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/users/export?format=json");
        string body = await response.Content.ReadAsStringAsync();

        // Assert
        body.ToLowerInvariant().Should().NotContain("password_hash");
        body.Should().NotContain("$argon2id$");
    }

    // ── Export: Pagination with cursor ────────────────────────────

    [Fact]
    public async Task Export_Json_PaginationCursor_FetchesNextPage()
    {
        // Arrange — seed 5 users; fetch 2 at a time.
        for (int i = 0; i < 5; i++)
            await CreateTestUserAsync();

        // Act — first page
        HttpResponseMessage page1Response = await _adminClient.GetAsync(
            "/api/v1/admin/users/export?format=json&pageSize=2");
        page1Response.StatusCode.Should().Be(HttpStatusCode.OK);

        string page1Json = await page1Response.Content.ReadAsStringAsync();
        using JsonDocument page1Doc = JsonDocument.Parse(page1Json);

        page1Doc.RootElement.TryGetProperty("next_cursor", out JsonElement cursorEl).Should().BeTrue();
        // next_cursor may be null if fewer than pageSize records exist.
        // If it is present and non-null, verify we can use it.
        if (cursorEl.ValueKind == JsonValueKind.String)
        {
            string cursor = cursorEl.GetString()!;
            cursor.Should().NotBeNullOrEmpty();

            // Act — second page
            HttpResponseMessage page2Response = await _adminClient.GetAsync(
                $"/api/v1/admin/users/export?format=json&pageSize=2&cursor={Uri.EscapeDataString(cursor)}");
            page2Response.StatusCode.Should().Be(HttpStatusCode.OK);

            string page2Json = await page2Response.Content.ReadAsStringAsync();
            using JsonDocument page2Doc = JsonDocument.Parse(page2Json);
            page2Doc.RootElement.GetProperty("data").ValueKind.Should().Be(JsonValueKind.Array);
        }
    }

    // ── Import: Happy path CSV ─────────────────────────────────────

    [Fact]
    public async Task Import_Csv_ValidUsers_ReturnsSuccess()
    {
        // Arrange — unique emails to avoid clashes with other tests.
        string suffix = Guid.NewGuid().ToString("N")[..6];
        string csv = $"""
            email,username,password_hash,display_name,is_active
            import_a_{suffix}@test.local,import_a_{suffix},MyP4ssword!123,,true
            import_b_{suffix}@test.local,import_b_{suffix},MyP4ssword!456,,true
            """;

        MultipartFormDataContent form = BuildCsvPayload(csv);

        // Act
        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=plaintext", form);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("total_rows").GetInt32().Should().Be(2);
        root.GetProperty("success_count").GetInt32().Should().Be(2);
        root.GetProperty("failure_count").GetInt32().Should().Be(0);
        root.GetProperty("is_dry_run").GetBoolean().Should().BeFalse();
    }

    // ── Import: Happy path JSON ────────────────────────────────────

    [Fact]
    public async Task Import_Json_ValidUsers_ReturnsSuccess()
    {
        string suffix = Guid.NewGuid().ToString("N")[..6];
        string jsonPayload = $$"""
            [
              { "email": "json_a_{{suffix}}@test.local", "username": "json_a_{{suffix}}", "password_hash": "PassW0rd!x", "is_active": true },
              { "email": "json_b_{{suffix}}@test.local", "username": "json_b_{{suffix}}", "password_hash": "PassW0rd!y", "is_active": true }
            ]
            """;

        MultipartFormDataContent form = BuildJsonPayload(jsonPayload);

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=json&hashAlgorithm=plaintext", form);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("success_count").GetInt32().Should().Be(2);
        doc.RootElement.GetProperty("failure_count").GetInt32().Should().Be(0);
    }

    // ── Import: Duplicate email ────────────────────────────────────

    [Fact]
    public async Task Import_Csv_DuplicateEmail_ReportsFailure()
    {
        // Arrange — pre-create a user whose email we will attempt to import again.
        string suffix = Guid.NewGuid().ToString("N")[..6];
        string existingEmail = $"dup_email_{suffix}@test.local";
        await CreateTestUserAsync(email: existingEmail);

        string csv = $"""
            email,username,password_hash
            {existingEmail},dup_user_{suffix},SomePassword1!
            """;

        MultipartFormDataContent form = BuildCsvPayload(csv);

        // Act
        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=plaintext", form);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("success_count").GetInt32().Should().Be(0);
        doc.RootElement.GetProperty("failure_count").GetInt32().Should().Be(1);

        JsonElement errors = doc.RootElement.GetProperty("errors");
        errors.GetArrayLength().Should().Be(1);
        errors[0].GetProperty("field").GetString().Should().Be("email");
        errors[0].GetProperty("error").GetString()!.Should().Contain(existingEmail);
    }

    // ── Import: Duplicate username ─────────────────────────────────

    [Fact]
    public async Task Import_Csv_DuplicateUsername_ReportsFailure()
    {
        // Arrange — pre-create a user whose username we will attempt to import again.
        string suffix = Guid.NewGuid().ToString("N")[..6];
        string existingUsername = $"dup_uname_{suffix}";
        await CreateTestUserAsync(username: existingUsername);

        string csv = $"""
            email,username,password_hash
            totally_unique_{suffix}@test.local,{existingUsername},SomePassword1!
            """;

        MultipartFormDataContent form = BuildCsvPayload(csv);

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=plaintext", form);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("success_count").GetInt32().Should().Be(0);
        doc.RootElement.GetProperty("failure_count").GetInt32().Should().Be(1);

        JsonElement errors = doc.RootElement.GetProperty("errors");
        errors[0].GetProperty("field").GetString().Should().Be("username");
    }

    // ── Import: Dry-run mode ───────────────────────────────────────

    [Fact]
    public async Task Import_DryRun_DoesNotPersistUsers()
    {
        string suffix = Guid.NewGuid().ToString("N")[..6];
        string csv = $"""
            email,username,password_hash
            dryrun_{suffix}@test.local,dryrun_{suffix},DryRunPass1!
            """;

        MultipartFormDataContent form = BuildCsvPayload(csv);

        // Act — dry run
        HttpResponseMessage dryRunResponse = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=plaintext&dryRun=true", form);

        dryRunResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        string dryRunJson = await dryRunResponse.Content.ReadAsStringAsync();
        using JsonDocument dryDoc = JsonDocument.Parse(dryRunJson);

        dryDoc.RootElement.GetProperty("is_dry_run").GetBoolean().Should().BeTrue();
        dryDoc.RootElement.GetProperty("success_count").GetInt32().Should().Be(1);

        // Assert — user must NOT exist after a dry run.
        HttpResponseMessage listResponse = await _adminClient.GetAsync("/api/v1/users");
        listResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        string listJson = await listResponse.Content.ReadAsStringAsync();

        using JsonDocument listDoc = JsonDocument.Parse(listJson);
        bool userCreated = listDoc.RootElement
            .EnumerateArray()
            .Any(u => u.GetProperty("email").GetString() == $"dryrun_{suffix}@test.local");

        userCreated.Should().BeFalse("dry run must not persist any records");
    }

    // ── Import: Hash format validation ────────────────────────────

    [Fact]
    public async Task Import_Csv_ArgonHashWithWrongPrefix_ReportsError()
    {
        string suffix = Guid.NewGuid().ToString("N")[..6];
        // Provide a bcrypt-looking hash but declare it as argon2id.
        string csv = $"""
            email,username,password_hash
            hashval_{suffix}@test.local,hashval_{suffix},$2a$12$somebcrypthashedvalue
            """;

        MultipartFormDataContent form = BuildCsvPayload(csv);

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=argon2id", form);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("failure_count").GetInt32().Should().Be(1);
        JsonElement errors = doc.RootElement.GetProperty("errors");
        errors[0].GetProperty("field").GetString().Should().Be("password_hash");
        errors[0].GetProperty("error").GetString()!.Should().Contain("argon2id");
    }

    // ── Import: Invalid email format ──────────────────────────────

    [Fact]
    public async Task Import_Csv_InvalidEmailFormat_ReportsError()
    {
        string csv = """
            email,username,password_hash
            not-an-email,valid_user123,Password123!
            """;

        MultipartFormDataContent form = BuildCsvPayload(csv);

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=plaintext", form);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("failure_count").GetInt32().Should().BeGreaterThan(0);
        JsonElement errors = doc.RootElement.GetProperty("errors");
        errors[0].GetProperty("field").GetString().Should().Be("email");
    }

    // ── Import: Missing required email field ──────────────────────

    [Fact]
    public async Task Import_Csv_MissingEmail_ReportsError()
    {
        string csv = """
            email,username,password_hash
            ,valid_user_xyz,Password123!
            """;

        MultipartFormDataContent form = BuildCsvPayload(csv);

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=plaintext", form);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("failure_count").GetInt32().Should().BeGreaterThan(0);
        doc.RootElement.GetProperty("errors").EnumerateArray()
            .Should().Contain(e => e.GetProperty("field").GetString() == "email");
    }

    // ── Import: Intra-batch duplicate email ───────────────────────

    [Fact]
    public async Task Import_Csv_IntraBatchDuplicateEmail_ReportsError()
    {
        string suffix = Guid.NewGuid().ToString("N")[..6];
        string csv = $"""
            email,username,password_hash
            same_{suffix}@test.local,user_a_{suffix},Password1!
            same_{suffix}@test.local,user_b_{suffix},Password2!
            """;

        MultipartFormDataContent form = BuildCsvPayload(csv);

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=csv&hashAlgorithm=plaintext", form);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        // First row should succeed; second is a duplicate.
        doc.RootElement.GetProperty("total_rows").GetInt32().Should().Be(2);
        doc.RootElement.GetProperty("success_count").GetInt32().Should().Be(1);
        doc.RootElement.GetProperty("failure_count").GetInt32().Should().Be(1);
    }

    // ── Import: Unauthenticated request ───────────────────────────

    [Fact]
    public async Task Import_WithoutAdminKey_ReturnsUnauthorizedOrForbidden()
    {
        string csv = "email,username\ntest@test.local,testuser";
        MultipartFormDataContent form = BuildCsvPayload(csv);

        HttpResponseMessage response = await _unauthClient.PostAsync(
            "/api/v1/admin/users/import?format=csv", form);

        // Without X-CSRF-Token, CSRF middleware returns 403 before admin key middleware.
        // Without X-Api-Key (but with CSRF), admin middleware returns 401.
        // Either way, the request is rejected.
        response.StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    // ── Export: Unauthenticated request ───────────────────────────

    [Fact]
    public async Task Export_WithoutAdminKey_Returns401()
    {
        HttpResponseMessage response = await _unauthClient.GetAsync(
            "/api/v1/admin/users/export");

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ── Import: Invalid format query param ────────────────────────

    [Fact]
    public async Task Import_InvalidFormat_Returns400()
    {
        string csv = "email,username\ntest@test.local,testuser";
        MultipartFormDataContent form = BuildCsvPayload(csv);

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/users/import?format=xml", form);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── Export: Invalid format query param ────────────────────────

    [Fact]
    public async Task Export_InvalidFormat_Returns400()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/users/export?format=xml");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── Job status: unknown job ID returns 404 ────────────────────

    [Fact]
    public async Task JobStatus_UnknownId_Returns404()
    {
        Guid unknownId = Guid.NewGuid();

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/exports/{unknownId}/status");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }
}
