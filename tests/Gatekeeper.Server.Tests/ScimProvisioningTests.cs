using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for SCIM 2.0 provisioning endpoints (RFC 7642-7644).
/// Covers user CRUD, group CRUD, patch operations, filtering, pagination,
/// error responses, and discovery endpoints.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class ScimProvisioningTests
{
    private readonly HttpClient _adminClient;
    private readonly HttpClient _publicClient;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public ScimProvisioningTests(GatekeeperWebApplicationFactory factory)
    {
        _adminClient = factory.CreateAdminClient();
        _publicClient = factory.CreatePublicClient();
    }

    // ── SCIM User CRUD ─────────────────────────────────────────────

    [Fact]
    public async Task ScimUser_Create_ReturnsCreatedWithScimRepresentation()
    {
        var payload = new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:User" },
            userName = $"scim-create-{Guid.NewGuid():N}",
            displayName = "SCIM Test User",
            emails = new[] { new { value = $"scim-{Guid.NewGuid():N}@example.com", type = "work", primary = true } },
            active = true
        };

        HttpResponseMessage response = await PostScimJson(_adminClient, "/scim/v2/Users", payload);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("schemas").GetArrayLength().Should().Be(1);
        root.GetProperty("schemas")[0].GetString().Should().Be("urn:ietf:params:scim:schemas:core:2.0:User");
        root.GetProperty("id").GetString().Should().NotBeNullOrWhiteSpace();
        root.GetProperty("userName").GetString().Should().Be(payload.userName);
        root.GetProperty("displayName").GetString().Should().Be("SCIM Test User");
        root.GetProperty("active").GetBoolean().Should().BeTrue();
        root.GetProperty("meta").GetProperty("resourceType").GetString().Should().Be("User");
    }

    [Fact]
    public async Task ScimUser_GetById_ReturnsUser()
    {
        // Create a user first
        string userId = await CreateScimUserAndReturnId();

        HttpResponseMessage response = await _adminClient.GetAsync($"/scim/v2/Users/{userId}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("id").GetString().Should().Be(userId);
    }

    [Fact]
    public async Task ScimUser_GetById_NotFound_Returns404()
    {
        Guid fakeId = Guid.NewGuid();
        HttpResponseMessage response = await _adminClient.GetAsync($"/scim/v2/Users/{fakeId}");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("status").GetInt32().Should().Be(404);
        doc.RootElement.GetProperty("schemas")[0].GetString()
            .Should().Be("urn:ietf:params:scim:api:messages:2.0:Error");
    }

    [Fact]
    public async Task ScimUser_List_ReturnsListResponse()
    {
        // Create a user to ensure at least one result
        await CreateScimUserAndReturnId();

        HttpResponseMessage response = await _adminClient.GetAsync("/scim/v2/Users?startIndex=1&count=10");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("schemas")[0].GetString()
            .Should().Be("urn:ietf:params:scim:api:messages:2.0:ListResponse");
        root.GetProperty("totalResults").GetInt32().Should().BeGreaterThanOrEqualTo(1);
        root.GetProperty("startIndex").GetInt32().Should().Be(1);
        root.GetProperty("Resources").GetArrayLength().Should().BeGreaterThanOrEqualTo(1);
    }

    [Fact]
    public async Task ScimUser_Replace_UpdatesUser()
    {
        string userId = await CreateScimUserAndReturnId();

        var replacementPayload = new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:User" },
            userName = $"scim-replaced-{Guid.NewGuid():N}",
            displayName = "Replaced User",
            emails = new[] { new { value = $"replaced-{Guid.NewGuid():N}@example.com", type = "work", primary = true } },
            active = true
        };

        HttpResponseMessage response = await PutScimJson(_adminClient, $"/scim/v2/Users/{userId}", replacementPayload);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("displayName").GetString().Should().Be("Replaced User");
    }

    [Fact]
    public async Task ScimUser_Patch_ReplaceDisplayName()
    {
        string userId = await CreateScimUserAndReturnId();

        var patchPayload = new
        {
            schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:PatchOp" },
            Operations = new[]
            {
                new { op = "replace", path = "displayName", value = (object)"Patched Display Name" }
            }
        };

        HttpResponseMessage response = await PatchScimJson(_adminClient, $"/scim/v2/Users/{userId}", patchPayload);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("displayName").GetString().Should().Be("Patched Display Name");
    }

    [Fact]
    public async Task ScimUser_Patch_DeactivateUser()
    {
        string userId = await CreateScimUserAndReturnId();

        var patchPayload = new
        {
            schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:PatchOp" },
            Operations = new[]
            {
                new { op = "replace", path = "active", value = (object)false }
            }
        };

        HttpResponseMessage response = await PatchScimJson(_adminClient, $"/scim/v2/Users/{userId}", patchPayload);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("active").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task ScimUser_Delete_Returns204()
    {
        string userId = await CreateScimUserAndReturnId();

        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync($"/scim/v2/Users/{userId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify it's gone
        HttpResponseMessage getResponse = await _adminClient.GetAsync($"/scim/v2/Users/{userId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ScimUser_Delete_NotFound_Returns404()
    {
        Guid fakeId = Guid.NewGuid();
        HttpResponseMessage response = await _adminClient.DeleteAsync($"/scim/v2/Users/{fakeId}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ScimUser_Filter_ByUserName()
    {
        string userName = $"scim-filter-{Guid.NewGuid():N}";
        await CreateScimUserAndReturnId(userName);

        string encodedFilter = Uri.EscapeDataString($"userName eq \"{userName}\"");
        HttpResponseMessage response = await _adminClient.GetAsync($"/scim/v2/Users?filter={encodedFilter}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("totalResults").GetInt32().Should().Be(1);
        root.GetProperty("Resources")[0].GetProperty("userName").GetString().Should().Be(userName);
    }

    [Fact]
    public async Task ScimUser_Pagination_RespectsStartIndexAndCount()
    {
        // Create a few users
        for (int i = 0; i < 3; i++)
        {
            await CreateScimUserAndReturnId();
        }

        HttpResponseMessage response = await _adminClient.GetAsync("/scim/v2/Users?startIndex=1&count=2");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("startIndex").GetInt32().Should().Be(1);
        root.GetProperty("itemsPerPage").GetInt32().Should().BeLessThanOrEqualTo(2);
    }

    [Fact]
    public async Task ScimUser_Create_MissingUserName_Returns400()
    {
        var payload = new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:User" },
            displayName = "No Username"
        };

        HttpResponseMessage response = await PostScimJson(_adminClient, "/scim/v2/Users", payload);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("status").GetInt32().Should().Be(400);
        doc.RootElement.GetProperty("scimType").GetString().Should().Be("invalidValue");
    }

    // ── SCIM Group CRUD ────────────────────────────────────────────

    [Fact]
    public async Task ScimGroup_Create_ReturnsCreatedWithScimRepresentation()
    {
        var payload = new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:Group" },
            displayName = $"SCIM Group {Guid.NewGuid():N}"
        };

        HttpResponseMessage response = await PostScimJson(_adminClient, "/scim/v2/Groups", payload);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("schemas")[0].GetString()
            .Should().Be("urn:ietf:params:scim:schemas:core:2.0:Group");
        root.GetProperty("id").GetString().Should().NotBeNullOrWhiteSpace();
        root.GetProperty("displayName").GetString().Should().StartWith("SCIM Group");
        root.GetProperty("meta").GetProperty("resourceType").GetString().Should().Be("Group");
    }

    [Fact]
    public async Task ScimGroup_GetById_ReturnsGroup()
    {
        string groupId = await CreateScimGroupAndReturnId();

        HttpResponseMessage response = await _adminClient.GetAsync($"/scim/v2/Groups/{groupId}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("id").GetString().Should().Be(groupId);
    }

    [Fact]
    public async Task ScimGroup_GetById_NotFound_Returns404()
    {
        Guid fakeId = Guid.NewGuid();
        HttpResponseMessage response = await _adminClient.GetAsync($"/scim/v2/Groups/{fakeId}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ScimGroup_List_ReturnsListResponse()
    {
        await CreateScimGroupAndReturnId();

        HttpResponseMessage response = await _adminClient.GetAsync("/scim/v2/Groups?startIndex=1&count=10");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("schemas")[0].GetString()
            .Should().Be("urn:ietf:params:scim:api:messages:2.0:ListResponse");
        root.GetProperty("totalResults").GetInt32().Should().BeGreaterThanOrEqualTo(1);
    }

    [Fact]
    public async Task ScimGroup_Replace_UpdatesGroup()
    {
        string groupId = await CreateScimGroupAndReturnId();

        var replacementPayload = new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:Group" },
            displayName = $"Replaced Group {Guid.NewGuid():N}"
        };

        HttpResponseMessage response = await PutScimJson(_adminClient, $"/scim/v2/Groups/{groupId}", replacementPayload);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("displayName").GetString().Should().StartWith("Replaced Group");
    }

    [Fact]
    public async Task ScimGroup_Delete_Returns204()
    {
        string groupId = await CreateScimGroupAndReturnId();

        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync($"/scim/v2/Groups/{groupId}");
        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        HttpResponseMessage getResponse = await _adminClient.GetAsync($"/scim/v2/Groups/{groupId}");
        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ScimGroup_Delete_NotFound_Returns404()
    {
        Guid fakeId = Guid.NewGuid();
        HttpResponseMessage response = await _adminClient.DeleteAsync($"/scim/v2/Groups/{fakeId}");
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ScimGroup_Create_MissingDisplayName_Returns400()
    {
        var payload = new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:Group" }
        };

        HttpResponseMessage response = await PostScimJson(_adminClient, "/scim/v2/Groups", payload);
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    // ── SCIM Patch Operations ──────────────────────────────────────

    [Fact]
    public async Task ScimGroup_Patch_ReplaceDisplayName()
    {
        string groupId = await CreateScimGroupAndReturnId();

        var patchPayload = new
        {
            schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:PatchOp" },
            Operations = new[]
            {
                new { op = "replace", path = "displayName", value = (object)"Patched Group Name" }
            }
        };

        HttpResponseMessage response = await PatchScimJson(_adminClient, $"/scim/v2/Groups/{groupId}", patchPayload);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("displayName").GetString().Should().Be("Patched Group Name");
    }

    [Fact]
    public async Task ScimGroup_Patch_AddMember()
    {
        string groupId = await CreateScimGroupAndReturnId();
        string userId = await CreateScimUserAndReturnId();

        var patchPayload = new
        {
            schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:PatchOp" },
            Operations = new[]
            {
                new
                {
                    op = "add",
                    path = "members",
                    value = (object)new[] { new { value = userId } }
                }
            }
        };

        HttpResponseMessage response = await PatchScimJson(_adminClient, $"/scim/v2/Groups/{groupId}", patchPayload);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement members = doc.RootElement.GetProperty("members");
        members.GetArrayLength().Should().Be(1);
        members[0].GetProperty("value").GetString().Should().Be(userId);
    }

    [Fact]
    public async Task ScimGroup_Patch_RemoveMember()
    {
        string groupId = await CreateScimGroupAndReturnId();
        string userId = await CreateScimUserAndReturnId();

        // First add the member
        var addPatch = new
        {
            schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:PatchOp" },
            Operations = new[]
            {
                new
                {
                    op = "add",
                    path = "members",
                    value = (object)new[] { new { value = userId } }
                }
            }
        };
        await PatchScimJson(_adminClient, $"/scim/v2/Groups/{groupId}", addPatch);

        // Then remove the member
        var removePatch = new
        {
            schemas = new[] { "urn:ietf:params:scim:api:messages:2.0:PatchOp" },
            Operations = new[]
            {
                new
                {
                    op = "remove",
                    path = $"members[value eq \"{userId}\"]",
                    value = (object?)null
                }
            }
        };

        HttpResponseMessage response = await PatchScimJson(_adminClient, $"/scim/v2/Groups/{groupId}", removePatch);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        doc.RootElement.GetProperty("members").GetArrayLength().Should().Be(0);
    }

    // ── SCIM Discovery Endpoints ───────────────────────────────────

    [Fact]
    public async Task ScimServiceProviderConfig_ReturnsExpectedFields()
    {
        // Discovery endpoints should be publicly accessible (no API key required)
        HttpResponseMessage response = await _publicClient.GetAsync("/scim/v2/ServiceProviderConfig");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("schemas")[0].GetString()
            .Should().Be("urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig");
        root.GetProperty("patch").GetProperty("supported").GetBoolean().Should().BeTrue();
        root.GetProperty("filter").GetProperty("supported").GetBoolean().Should().BeTrue();
        root.GetProperty("bulk").GetProperty("supported").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task ScimSchemas_ReturnsUserAndGroupSchemas()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/scim/v2/Schemas");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("totalResults").GetInt32().Should().Be(2);
        root.GetProperty("Resources").GetArrayLength().Should().Be(2);

        // Verify both User and Group schemas are present
        string json = await response.Content.ReadAsStringAsync();
        json.Should().Contain("urn:ietf:params:scim:schemas:core:2.0:User");
        json.Should().Contain("urn:ietf:params:scim:schemas:core:2.0:Group");
    }

    [Fact]
    public async Task ScimResourceTypes_ReturnsUserAndGroupTypes()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/scim/v2/ResourceTypes");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = doc.RootElement;

        root.GetProperty("totalResults").GetInt32().Should().Be(2);
        root.GetProperty("Resources").GetArrayLength().Should().Be(2);

        string json = await response.Content.ReadAsStringAsync();
        json.Should().Contain("/scim/v2/Users");
        json.Should().Contain("/scim/v2/Groups");
    }

    // ── SCIM Auth Tests ────────────────────────────────────────────

    [Fact]
    public async Task ScimUser_WithoutApiKey_Returns401()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/scim/v2/Users");
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ScimGroup_WithoutApiKey_Returns401()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/scim/v2/Groups");
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    // ── SCIM User with ExternalId ──────────────────────────────────

    [Fact]
    public async Task ScimUser_Create_WithExternalId_PreservesIt()
    {
        string externalId = $"ext-{Guid.NewGuid():N}";
        var payload = new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:User" },
            userName = $"scim-ext-{Guid.NewGuid():N}",
            externalId,
            active = true
        };

        HttpResponseMessage createResponse = await PostScimJson(_adminClient, "/scim/v2/Users", payload);
        createResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument doc = JsonDocument.Parse(await createResponse.Content.ReadAsStringAsync());
        string userId = doc.RootElement.GetProperty("id").GetString()!;

        // Retrieve and verify externalId is preserved
        HttpResponseMessage getResponse = await _adminClient.GetAsync($"/scim/v2/Users/{userId}");
        using JsonDocument getDoc = JsonDocument.Parse(await getResponse.Content.ReadAsStringAsync());
        getDoc.RootElement.GetProperty("externalId").GetString().Should().Be(externalId);
    }

    // ── SCIM Group with Members ────────────────────────────────────

    [Fact]
    public async Task ScimGroup_Create_WithMembers()
    {
        string userId = await CreateScimUserAndReturnId();

        var payload = new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:Group" },
            displayName = $"Group With Members {Guid.NewGuid():N}",
            members = new[] { new { value = userId } }
        };

        HttpResponseMessage response = await PostScimJson(_adminClient, "/scim/v2/Groups", payload);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement members = doc.RootElement.GetProperty("members");
        members.GetArrayLength().Should().Be(1);
        members[0].GetProperty("value").GetString().Should().Be(userId);
    }

    // ── Helpers ────────────────────────────────────────────────────

    /// <summary>Creates a SCIM user and returns its ID.</summary>
    private async Task<string> CreateScimUserAndReturnId(string? userName = null)
    {
        userName ??= $"scim-user-{Guid.NewGuid():N}";
        var payload = new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:User" },
            userName,
            displayName = $"Test {userName}",
            emails = new[] { new { value = $"{userName}@example.com", type = "work", primary = true } },
            active = true
        };

        HttpResponseMessage response = await PostScimJson(_adminClient, "/scim/v2/Users", payload);
        response.EnsureSuccessStatusCode();

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return doc.RootElement.GetProperty("id").GetString()!;
    }

    /// <summary>Creates a SCIM group and returns its ID.</summary>
    private async Task<string> CreateScimGroupAndReturnId()
    {
        var payload = new
        {
            schemas = new[] { "urn:ietf:params:scim:schemas:core:2.0:Group" },
            displayName = $"Group-{Guid.NewGuid():N}"
        };

        HttpResponseMessage response = await PostScimJson(_adminClient, "/scim/v2/Groups", payload);
        response.EnsureSuccessStatusCode();

        using JsonDocument doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return doc.RootElement.GetProperty("id").GetString()!;
    }

    /// <summary>Posts JSON with application/json content type (also valid for SCIM per RFC 7644).</summary>
    private static async Task<HttpResponseMessage> PostScimJson(HttpClient client, string url, object payload)
    {
        string json = JsonSerializer.Serialize(payload, JsonOptions);
        var content = new StringContent(json, Encoding.UTF8, "application/json");
        return await client.PostAsync(url, content);
    }

    /// <summary>Puts JSON with application/json content type.</summary>
    private static async Task<HttpResponseMessage> PutScimJson(HttpClient client, string url, object payload)
    {
        string json = JsonSerializer.Serialize(payload, JsonOptions);
        var content = new StringContent(json, Encoding.UTF8, "application/json");
        return await client.PutAsync(url, content);
    }

    /// <summary>
    /// Patches JSON with application/json content type.
    /// Uses default (non-camelCase) serializer so that PascalCase property names such as
    /// "Operations" (required by RFC 7644 section 3.5.2) are preserved exactly.
    /// </summary>
    private static async Task<HttpResponseMessage> PatchScimJson(HttpClient client, string url, object payload)
    {
        string json = JsonSerializer.Serialize(payload);
        var content = new StringContent(json, Encoding.UTF8, "application/json");
        HttpRequestMessage request = new(HttpMethod.Patch, url) { Content = content };
        return await client.SendAsync(request);
    }
}
