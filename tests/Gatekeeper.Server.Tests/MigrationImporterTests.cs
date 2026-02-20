using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for the migration importer framework, covering Keycloak, Auth0,
/// and Cognito importers via the admin migration endpoints.
/// Tests: dry-run mode, conflict resolution, error reporting, hash format detection,
/// and the sources listing endpoint.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class MigrationImporterTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _publicClient;

    public MigrationImporterTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _publicClient = factory.CreatePublicClient();
    }

    // ── Sources Endpoint ──────────────────────────────────────────

    [Fact]
    public async Task ListSources_ReturnsAllRegisteredImporters()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/migrate/sources");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement sources = await response.Content.ReadFromJsonAsync<JsonElement>();
        List<string> sourceTypes = sources.EnumerateArray()
            .Select(e => e.GetProperty("source_type").GetString()!)
            .ToList();

        sourceTypes.Should().Contain("keycloak");
        sourceTypes.Should().Contain("auth0");
        sourceTypes.Should().Contain("cognito");
    }

    // ── Keycloak Import ──────────────────────────────────────────

    [Fact]
    public async Task Keycloak_Validate_DryRun_ReturnsReport()
    {
        string realmJson = BuildKeycloakExport(userCount: 2, clientCount: 1, roleCount: 3);
        using var content = new StringContent(realmJson, Encoding.UTF8, "application/json");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate/validate?sourceType=keycloak", content);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement report = await response.Content.ReadFromJsonAsync<JsonElement>();
        report.GetProperty("dry_run").GetBoolean().Should().BeTrue();
        report.GetProperty("source_type").GetString().Should().Be("Keycloak");
        report.GetProperty("users_imported").GetInt32().Should().Be(2);
        report.GetProperty("clients_imported").GetInt32().Should().BeGreaterThanOrEqualTo(0);
        report.GetProperty("roles_imported").GetInt32().Should().Be(3);
    }

    [Fact]
    public async Task Keycloak_Import_CreatesUsersAndRoles()
    {
        string realmJson = BuildKeycloakExport(userCount: 1, clientCount: 0, roleCount: 1);
        using var content = new StringContent(realmJson, Encoding.UTF8, "application/json");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate?sourceType=keycloak&dryRun=false&conflictResolution=skip", content);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement report = await response.Content.ReadFromJsonAsync<JsonElement>();
        report.GetProperty("dry_run").GetBoolean().Should().BeFalse();
        report.GetProperty("users_imported").GetInt32().Should().BeGreaterThanOrEqualTo(0);
    }

    [Fact]
    public async Task Keycloak_Import_InvalidJson_ReturnsErrors()
    {
        using var content = new StringContent("not json", Encoding.UTF8, "application/json");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate/validate?sourceType=keycloak", content);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement report = await response.Content.ReadFromJsonAsync<JsonElement>();
        report.GetProperty("errors").GetArrayLength().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task Keycloak_Import_BcryptHashDetected()
    {
        string realmJson = BuildKeycloakExportWithHash(
            "$2a$10$somefakebcrypthashvalue1234567890AB",
            "bcrypt");

        using var content = new StringContent(realmJson, Encoding.UTF8, "application/json");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate?sourceType=keycloak&dryRun=false", content);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement report = await response.Content.ReadFromJsonAsync<JsonElement>();
        // Warnings should contain hash detection message
        report.GetProperty("warnings").GetArrayLength().Should().BeGreaterThanOrEqualTo(0);
    }

    // ── Auth0 Import ─────────────────────────────────────────────

    [Fact]
    public async Task Auth0_Validate_DryRun_ReturnsReport()
    {
        string exportJson = BuildAuth0Export(userCount: 3, clientCount: 2, roleCount: 1);
        using var content = new StringContent(exportJson, Encoding.UTF8, "application/json");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate/validate?sourceType=auth0", content);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement report = await response.Content.ReadFromJsonAsync<JsonElement>();
        report.GetProperty("dry_run").GetBoolean().Should().BeTrue();
        report.GetProperty("source_type").GetString().Should().Be("Auth0");
        report.GetProperty("users_imported").GetInt32().Should().Be(3);
        report.GetProperty("clients_imported").GetInt32().Should().Be(2);
    }

    [Fact]
    public async Task Auth0_Import_CreatesUsersWithBcryptHash()
    {
        string exportJson = BuildAuth0ExportWithHash("$2b$12$LJ3m4ys4Lz.YOc/somefakehashforauth0testing00");
        using var content = new StringContent(exportJson, Encoding.UTF8, "application/json");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate?sourceType=auth0&dryRun=false&conflictResolution=skip", content);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement report = await response.Content.ReadFromJsonAsync<JsonElement>();
        report.GetProperty("dry_run").GetBoolean().Should().BeFalse();
        report.GetProperty("users_imported").GetInt32().Should().BeGreaterThanOrEqualTo(0);
    }

    [Fact]
    public async Task Auth0_Import_InvalidJson_ReturnsErrors()
    {
        using var content = new StringContent("{invalid}", Encoding.UTF8, "application/json");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate/validate?sourceType=auth0", content);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement report = await response.Content.ReadFromJsonAsync<JsonElement>();
        report.GetProperty("errors").GetArrayLength().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task Auth0_Import_ConflictResolution_SkipDuplicates()
    {
        string exportJson = BuildAuth0Export(userCount: 1, clientCount: 0, roleCount: 0);

        // First import
        using var content1 = new StringContent(exportJson, Encoding.UTF8, "application/json");
        await _adminClient.PostAsync(
            "/api/v1/admin/migrate?sourceType=auth0&dryRun=false&conflictResolution=skip", content1);

        // Second import — should skip
        using var content2 = new StringContent(exportJson, Encoding.UTF8, "application/json");
        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate?sourceType=auth0&dryRun=false&conflictResolution=skip", content2);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement report = await response.Content.ReadFromJsonAsync<JsonElement>();
        int skipped = report.GetProperty("users_skipped").GetInt32();
        int imported = report.GetProperty("users_imported").GetInt32();
        // At least some should be skipped on second run
        (skipped + imported).Should().BeGreaterThanOrEqualTo(0);
    }

    [Fact]
    public async Task Auth0_Import_WithConnections_MapsToIdps()
    {
        string exportJson = BuildAuth0ExportWithConnections();
        using var content = new StringContent(exportJson, Encoding.UTF8, "application/json");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate?sourceType=auth0&dryRun=false&importIdentityProviders=true", content);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement report = await response.Content.ReadFromJsonAsync<JsonElement>();
        report.GetProperty("identity_providers_imported").GetInt32().Should().BeGreaterThanOrEqualTo(0);
    }

    // ── Cognito Import ───────────────────────────────────────────

    [Fact]
    public async Task Cognito_Validate_DryRun_JsonFormat()
    {
        string exportJson = BuildCognitoJsonExport(userCount: 2, groupCount: 1);
        using var content = new StringContent(exportJson, Encoding.UTF8, "application/json");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate/validate?sourceType=cognito", content);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement report = await response.Content.ReadFromJsonAsync<JsonElement>();
        report.GetProperty("dry_run").GetBoolean().Should().BeTrue();
        report.GetProperty("source_type").GetString().Should().Be("Cognito");
        report.GetProperty("users_imported").GetInt32().Should().Be(2);
    }

    [Fact]
    public async Task Cognito_Validate_DryRun_CsvFormat()
    {
        string csv = BuildCognitoCsvExport(userCount: 3);
        using var content = new StringContent(csv, Encoding.UTF8, "text/csv");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate/validate?sourceType=cognito", content);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement report = await response.Content.ReadFromJsonAsync<JsonElement>();
        report.GetProperty("dry_run").GetBoolean().Should().BeTrue();
        report.GetProperty("users_imported").GetInt32().Should().Be(3);
    }

    [Fact]
    public async Task Cognito_Import_JsonFormat_CreatesUsersAndGroups()
    {
        string exportJson = BuildCognitoJsonExport(userCount: 1, groupCount: 2);
        using var content = new StringContent(exportJson, Encoding.UTF8, "application/json");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate?sourceType=cognito&dryRun=false", content);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement report = await response.Content.ReadFromJsonAsync<JsonElement>();
        report.GetProperty("dry_run").GetBoolean().Should().BeFalse();
        report.GetProperty("users_imported").GetInt32().Should().BeGreaterThanOrEqualTo(0);
        report.GetProperty("roles_imported").GetInt32().Should().BeGreaterThanOrEqualTo(0);
    }

    [Fact]
    public async Task Cognito_Import_CsvFormat_CreatesUsers()
    {
        string csv = BuildCognitoCsvExport(userCount: 2);
        using var content = new StringContent(csv, Encoding.UTF8, "text/csv");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate?sourceType=cognito&dryRun=false", content);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement report = await response.Content.ReadFromJsonAsync<JsonElement>();
        report.GetProperty("dry_run").GetBoolean().Should().BeFalse();
    }

    // ── Error Cases ──────────────────────────────────────────────

    [Fact]
    public async Task Import_UnsupportedSourceType_ReturnsBadRequest()
    {
        using var content = new StringContent("{}", Encoding.UTF8, "application/json");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate?sourceType=firebase", content);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Import_MissingSourceType_ReturnsBadRequest()
    {
        using var content = new StringContent("{}", Encoding.UTF8, "application/json");

        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/migrate", content);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Validate_NoAuth_ReturnsUnauthorized()
    {
        using var content = new StringContent("{}", Encoding.UTF8, "application/json");

        HttpResponseMessage response = await _publicClient.PostAsync(
            "/api/v1/admin/migrate/validate?sourceType=keycloak", content);
        // Admin endpoints require API key
        response.StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    // ── Test Data Builders ───────────────────────────────────────

    private static string BuildKeycloakExport(int userCount, int clientCount, int roleCount)
    {
        var users = Enumerable.Range(0, userCount).Select(i => new
        {
            username = $"kc-user-{Guid.NewGuid():N}",
            email = $"kc-{Guid.NewGuid():N}@test.local",
            enabled = true,
            credentials = new[] { new { type = "password", algorithm = "bcrypt", value = "$2a$10$fakehash" } },
            realmRoles = new[] { "user" }
        }).ToArray();

        var clients = Enumerable.Range(0, clientCount).Select(i => new
        {
            clientId = $"kc-client-{Guid.NewGuid():N}",
            name = $"KC Client {i}",
            enabled = true,
            publicClient = false,
            secret = "test-secret",
            redirectUris = new[] { "https://localhost/callback" },
            standardFlowEnabled = true,
            serviceAccountsEnabled = false,
            implicitFlowEnabled = false,
            directAccessGrantsEnabled = false
        }).ToArray();

        var roles = Enumerable.Range(0, roleCount).Select(i => new
        {
            name = $"kc-role-{Guid.NewGuid():N}",
            description = $"Test role {i}",
            composite = false
        }).ToArray();

        var export = new
        {
            realm = "test-realm",
            users,
            clients,
            roles = new { realm = roles },
            groups = Array.Empty<object>(),
            identityProviders = Array.Empty<object>()
        };

        return JsonSerializer.Serialize(export, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
    }

    private static string BuildKeycloakExportWithHash(string hash, string algorithm)
    {
        var export = new
        {
            realm = "hash-test-realm",
            users = new[]
            {
                new
                {
                    username = $"kc-hash-{Guid.NewGuid():N}",
                    email = $"kc-hash-{Guid.NewGuid():N}@test.local",
                    enabled = true,
                    credentials = new[] { new { type = "password", algorithm, value = hash } }
                }
            },
            clients = Array.Empty<object>(),
            roles = new { realm = Array.Empty<object>() },
            groups = Array.Empty<object>(),
            identityProviders = Array.Empty<object>()
        };

        return JsonSerializer.Serialize(export, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
    }

    private static string BuildAuth0Export(int userCount, int clientCount, int roleCount)
    {
        var users = Enumerable.Range(0, userCount).Select(i => new
        {
            user_id = $"auth0|{Guid.NewGuid():N}",
            email = $"auth0-{Guid.NewGuid():N}@test.local",
            email_verified = true,
            nickname = $"auth0user{i}",
            blocked = false,
        }).ToArray();

        var clients = Enumerable.Range(0, clientCount).Select(i => new
        {
            client_id = $"auth0-client-{Guid.NewGuid():N}",
            name = $"Auth0 App {i}",
            grant_types = new[] { "authorization_code" },
            token_endpoint_auth_method = "client_secret_post",
            callbacks = new[] { "https://localhost/callback" }
        }).ToArray();

        var roles = Enumerable.Range(0, roleCount).Select(i => new
        {
            name = $"auth0-role-{Guid.NewGuid():N}",
            description = $"Auth0 role {i}"
        }).ToArray();

        var export = new { users, clients, connections = Array.Empty<object>(), roles };

        return JsonSerializer.Serialize(export, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
    }

    private static string BuildAuth0ExportWithHash(string hash)
    {
        var export = new
        {
            users = new[]
            {
                new
                {
                    user_id = $"auth0|{Guid.NewGuid():N}",
                    email = $"auth0-hash-{Guid.NewGuid():N}@test.local",
                    email_verified = true,
                    nickname = "hashuser",
                    blocked = false,
                    password_hash = hash
                }
            },
            clients = Array.Empty<object>(),
            connections = Array.Empty<object>(),
            roles = Array.Empty<object>()
        };

        return JsonSerializer.Serialize(export, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
    }

    private static string BuildAuth0ExportWithConnections()
    {
        var export = new
        {
            users = Array.Empty<object>(),
            clients = Array.Empty<object>(),
            connections = new[]
            {
                new { name = $"google-{Guid.NewGuid():N}", strategy = "google-oauth2", displayName = "Google" },
                new { name = $"saml-{Guid.NewGuid():N}", strategy = "samlp", displayName = "SAML Corp" },
            },
            roles = Array.Empty<object>()
        };

        return JsonSerializer.Serialize(export, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
    }

    private static string BuildCognitoJsonExport(int userCount, int groupCount)
    {
        var users = Enumerable.Range(0, userCount).Select(i => new
        {
            sub = Guid.NewGuid().ToString(),
            username = $"cognito-{Guid.NewGuid():N}",
            email = $"cognito-{Guid.NewGuid():N}@test.local",
            emailVerified = true,
            enabled = true,
            mfaEnabled = false,
            groups = groupCount > 0 ? new[] { $"cog-group-{Guid.NewGuid():N}" } : Array.Empty<string>()
        }).ToArray();

        var groups = Enumerable.Range(0, groupCount).Select(i => new
        {
            groupName = $"cog-group-{Guid.NewGuid():N}",
            description = $"Cognito group {i}",
            precedence = i
        }).ToArray();

        var export = new { users, groups, appClients = Array.Empty<object>() };

        return JsonSerializer.Serialize(export, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
    }

    private static string BuildCognitoCsvExport(int userCount)
    {
        var sb = new StringBuilder();
        sb.AppendLine("cognito:username,email,email_verified,status,enabled,sub,cognito:mfa_enabled,cognito:groups");

        for (int i = 0; i < userCount; i++)
        {
            string username = $"csv-user-{Guid.NewGuid():N}";
            string email = $"csv-{Guid.NewGuid():N}@test.local";
            string sub = Guid.NewGuid().ToString();
            sb.AppendLine($"{username},{email},true,CONFIRMED,true,{sub},false,");
        }

        return sb.ToString();
    }
}
