using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for Phase 9 Tasks 9.10–9.13: Theme and Branding.
/// Covers theme CRUD, activation, CSS generation, asset management,
/// presets, import/export, login page templates, and auth enforcement.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class ThemeBrandingTests
{
    private readonly HttpClient _adminClient;
    private readonly HttpClient _anonClient;
    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNameCaseInsensitive = true };

    public ThemeBrandingTests(GatekeeperWebApplicationFactory factory)
    {
        _adminClient = factory.CreateAdminClient();
        _anonClient = factory.CreateClient();
    }

    // ── Theme CRUD ───────────────────────────────────────────────

    [Fact]
    public async Task CreateTheme_ReturnsCreated()
    {
        var request = new
        {
            Name = $"TestTheme_{Guid.NewGuid():N}",
            IsActive = true,
            PrimaryColor = "#007bff",
            SecondaryColor = "#6c757d",
            AccentColor = "#28a745",
            BackgroundColor = "#ffffff",
            TextColor = "#212529",
            ErrorColor = "#dc3545",
            FontFamily = "Inter, sans-serif"
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/themes", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("id").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("name").GetString().Should().Be(request.Name);
        root.GetProperty("primary_color").GetString().Should().Be("#007bff");
    }

    [Fact]
    public async Task ListThemes_ReturnsCreatedTheme()
    {
        string themeName = $"ListTest_{Guid.NewGuid():N}";
        await CreateThemeAsync(themeName);

        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/themes");

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        List<string> names = doc.RootElement
            .EnumerateArray()
            .Select(e => e.GetProperty("name").GetString()!)
            .ToList();

        names.Should().Contain(themeName);
    }

    [Fact]
    public async Task GetTheme_ReturnsFullDetails()
    {
        string themeName = $"DetailTest_{Guid.NewGuid():N}";
        Guid themeId = await CreateThemeAsync(themeName, primaryColor: "#112233", fontFamily: "Roboto");

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/themes/{themeId}");

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("id").GetGuid().Should().Be(themeId);
        root.GetProperty("name").GetString().Should().Be(themeName);
        root.GetProperty("primary_color").GetString().Should().Be("#112233");
        root.GetProperty("font_family").GetString().Should().Be("Roboto");
        root.GetProperty("is_active").GetBoolean().Should().BeTrue();
        root.TryGetProperty("assets", out _).Should().BeTrue();
        root.TryGetProperty("created_at", out _).Should().BeTrue();
        root.TryGetProperty("updated_at", out _).Should().BeTrue();
    }

    [Fact]
    public async Task UpdateTheme_ModifiesFields()
    {
        string originalName = $"UpdateOrig_{Guid.NewGuid():N}";
        Guid themeId = await CreateThemeAsync(originalName, primaryColor: "#000000");

        string updatedName = $"UpdateNew_{Guid.NewGuid():N}";
        var updateRequest = new
        {
            Name = updatedName,
            IsActive = true,
            PrimaryColor = "#ff0000",
            SecondaryColor = (string?)null,
            AccentColor = (string?)null,
            BackgroundColor = (string?)null,
            TextColor = (string?)null,
            ErrorColor = (string?)null,
            FontFamily = "Arial"
        };

        HttpResponseMessage response = await _adminClient.PutAsJsonAsync(
            $"/api/v1/admin/themes/{themeId}", updateRequest, TestJsonOptions.SnakeCase);

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("name").GetString().Should().Be(updatedName);
        root.GetProperty("primary_color").GetString().Should().Be("#ff0000");
        root.GetProperty("font_family").GetString().Should().Be("Arial");
    }

    [Fact]
    public async Task DeleteTheme_ReturnsNoContent()
    {
        Guid themeId = await CreateThemeAsync($"DeleteTest_{Guid.NewGuid():N}");

        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/themes/{themeId}");

        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify GET now returns 404
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/themes/{themeId}");

        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Theme Activation ─────────────────────────────────────────

    [Fact]
    public async Task ActivateTheme_SetsAsDefault()
    {
        Guid theme1 = await CreateThemeAsync($"Activate1_{Guid.NewGuid():N}");
        Guid theme2 = await CreateThemeAsync($"Activate2_{Guid.NewGuid():N}");

        // Activate theme2
        HttpResponseMessage activateResponse = await _adminClient.PutAsync(
            $"/api/v1/admin/themes/{theme2}/activate", content: null);
        activateResponse.EnsureSuccessStatusCode();

        // Verify theme2 is now default
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/themes/{theme2}");
        getResponse.EnsureSuccessStatusCode();

        string json = await getResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        doc.RootElement.GetProperty("is_default").GetBoolean().Should().BeTrue();

        // Verify theme1 is NOT default
        HttpResponseMessage get1Response = await _adminClient.GetAsync(
            $"/api/v1/admin/themes/{theme1}");
        get1Response.EnsureSuccessStatusCode();

        string json1 = await get1Response.Content.ReadAsStringAsync();
        using JsonDocument doc1 = JsonDocument.Parse(json1);

        doc1.RootElement.GetProperty("is_default").GetBoolean().Should().BeFalse();
    }

    [Fact]
    public async Task GetActiveTheme_ReturnsPublicTheme()
    {
        string themeName = $"ActivePublic_{Guid.NewGuid():N}";
        Guid themeId = await CreateThemeAsync(themeName, primaryColor: "#aabbcc");

        // Activate the theme
        await _adminClient.PutAsync(
            $"/api/v1/admin/themes/{themeId}/activate", content: null);

        // Anonymous client should be able to fetch the active theme
        HttpResponseMessage response = await _anonClient.GetAsync("/api/v1/themes/active");

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("name").GetString().Should().Be(themeName);
        root.GetProperty("primary_color").GetString().Should().Be("#aabbcc");
        root.GetProperty("is_default").GetBoolean().Should().BeTrue();
    }

    // ── CSS Generation ───────────────────────────────────────────

    [Fact]
    public async Task GetActiveCss_ReturnsCssVariables()
    {
        Guid themeId = await CreateThemeAsync(
            $"CssTest_{Guid.NewGuid():N}",
            primaryColor: "#deadbe",
            secondaryColor: "#facade");

        // Activate the theme
        await _adminClient.PutAsync(
            $"/api/v1/admin/themes/{themeId}/activate", content: null);

        // Anonymous client fetches CSS
        HttpResponseMessage response = await _anonClient.GetAsync("/api/v1/themes/active/css");

        response.EnsureSuccessStatusCode();
        response.Content.Headers.ContentType!.MediaType.Should().Be("text/css");

        string css = await response.Content.ReadAsStringAsync();

        css.Should().Contain("--gk-primary-color: #deadbe");
        css.Should().Contain("--gk-secondary-color: #facade");
    }

    // ── Asset Management ─────────────────────────────────────────

    [Fact]
    public async Task UploadAsset_ReturnsCreated()
    {
        Guid themeId = await CreateThemeAsync($"AssetUpload_{Guid.NewGuid():N}");

        var assetRequest = new
        {
            AssetType = "Logo",
            FileName = "logo.png",
            ContentType = "image/png",
            DataBase64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/themes/{themeId}/assets", assetRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("id").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("file_name").GetString().Should().Be("logo.png");
        root.GetProperty("asset_type").GetString().Should().Be("Logo");
    }

    [Fact]
    public async Task GetAsset_ReturnsData()
    {
        Guid themeId = await CreateThemeAsync($"AssetGet_{Guid.NewGuid():N}");
        Guid assetId = await UploadAssetAsync(themeId);

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/themes/{themeId}/assets/{assetId}");

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("data_base64").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("file_name").GetString().Should().Be("logo.png");
    }

    [Fact]
    public async Task DeleteAsset_ReturnsNoContent()
    {
        Guid themeId = await CreateThemeAsync($"AssetDelete_{Guid.NewGuid():N}");
        Guid assetId = await UploadAssetAsync(themeId);

        HttpResponseMessage deleteResponse = await _adminClient.DeleteAsync(
            $"/api/v1/admin/themes/{themeId}/assets/{assetId}");

        deleteResponse.StatusCode.Should().Be(HttpStatusCode.NoContent);

        // Verify the asset is gone
        HttpResponseMessage getResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/themes/{themeId}/assets/{assetId}");

        getResponse.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Presets ───────────────────────────────────────────────────

    [Fact]
    public async Task GetPresets_ReturnsBuiltInList()
    {
        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/themes/presets");

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        List<string> names = doc.RootElement
            .EnumerateArray()
            .Select(e => e.GetProperty("name").GetString()!)
            .ToList();

        names.Should().HaveCount(4);
        names.Should().Contain("Default Light");
        names.Should().Contain("Dark Mode");
        names.Should().Contain("Corporate Blue");
        names.Should().Contain("High Contrast (WCAG AAA)");
    }

    [Fact]
    public async Task ApplyPreset_CreatesTheme()
    {
        HttpResponseMessage response = await _adminClient.PostAsync(
            "/api/v1/admin/themes/presets/Default%20Light/apply", content: null);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("id").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("name").GetString().Should().Be("Default Light");
        root.GetProperty("primary_color").GetString().Should().Be("#007bff");
    }

    // ── Import / Export ──────────────────────────────────────────

    [Fact]
    public async Task ExportTheme_ReturnsFullEnvelope()
    {
        Guid themeId = await CreateThemeAsync(
            $"ExportTest_{Guid.NewGuid():N}",
            primaryColor: "#112233");
        await UploadAssetAsync(themeId);

        HttpResponseMessage response = await _adminClient.GetAsync(
            $"/api/v1/admin/themes/{themeId}/export");

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("name").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("primary_color").GetString().Should().Be("#112233");
        root.TryGetProperty("assets", out JsonElement assets).Should().BeTrue();
        assets.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);
        assets[0].GetProperty("data_base64").GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task ImportTheme_CreatesFromEnvelope()
    {
        // Create and export a theme
        Guid sourceThemeId = await CreateThemeAsync(
            $"ImportSource_{Guid.NewGuid():N}",
            primaryColor: "#aabbcc");
        await UploadAssetAsync(sourceThemeId);

        HttpResponseMessage exportResponse = await _adminClient.GetAsync(
            $"/api/v1/admin/themes/{sourceThemeId}/export");
        exportResponse.EnsureSuccessStatusCode();

        string exportJson = await exportResponse.Content.ReadAsStringAsync();
        JsonElement exportData = JsonDocument.Parse(exportJson).RootElement;

        // Import the export envelope
        HttpResponseMessage importResponse = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/themes/import",
            JsonSerializer.Deserialize<JsonElement>(exportJson));

        importResponse.StatusCode.Should().Be(HttpStatusCode.Created);

        string importJson = await importResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(importJson);
        JsonElement root = doc.RootElement;

        // Imported theme should have a new ID but same values
        Guid importedId = root.GetProperty("id").GetGuid();
        importedId.Should().NotBe(sourceThemeId);
        root.GetProperty("primary_color").GetString().Should().Be("#aabbcc");
    }

    // ── Login Page Templates ─────────────────────────────────────

    [Fact]
    public async Task CreateTemplate_ReturnsCreated()
    {
        var request = new
        {
            Name = $"TestLogin_{Guid.NewGuid():N}",
            TemplateType = "Login",
            HtmlTemplate = "<html><body>{{primaryColor}}</body></html>",
            IsActive = true
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/login-page-templates", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("id").GetString().Should().NotBeNullOrEmpty();
        root.GetProperty("name").GetString().Should().Be(request.Name);
        root.GetProperty("template_type").GetString().Should().Be("Login");
        root.GetProperty("is_active").GetBoolean().Should().BeTrue();
    }

    [Fact]
    public async Task ListTemplates_ReturnsCreatedTemplate()
    {
        string templateName = $"ListTpl_{Guid.NewGuid():N}";
        await CreateTemplateAsync(templateName);

        HttpResponseMessage response = await _adminClient.GetAsync(
            "/api/v1/admin/login-page-templates");

        response.EnsureSuccessStatusCode();

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);

        List<string> names = doc.RootElement
            .EnumerateArray()
            .Select(e => e.GetProperty("name").GetString()!)
            .ToList();

        names.Should().Contain(templateName);
    }

    [Fact]
    public async Task RenderPage_ReturnsMergedHtml()
    {
        // Create a theme with a known primary color and activate it
        string primaryColor = "#c0ffee";
        Guid themeId = await CreateThemeAsync(
            $"RenderTheme_{Guid.NewGuid():N}",
            primaryColor: primaryColor);

        await _adminClient.PutAsync(
            $"/api/v1/admin/themes/{themeId}/activate", content: null);

        // Create a login template with a mustache placeholder
        string templateName = $"RenderTpl_{Guid.NewGuid():N}";
        var templateRequest = new
        {
            Name = templateName,
            TemplateType = "Login",
            HtmlTemplate = "<html><head></head><body style=\"color:{{primaryColor}}\">Welcome</body></html>",
            IsActive = true
        };

        await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/login-page-templates", templateRequest, TestJsonOptions.SnakeCase);

        // Anonymous client renders the login page
        HttpResponseMessage response = await _anonClient.GetAsync("/api/v1/pages/Login");

        response.EnsureSuccessStatusCode();
        response.Content.Headers.ContentType!.MediaType.Should().Be("text/html");

        string html = await response.Content.ReadAsStringAsync();

        // The placeholder should have been replaced with the actual color
        html.Should().Contain(primaryColor);
        html.Should().NotContain("{{primaryColor}}");
    }

    // ── Auth Enforcement ─────────────────────────────────────────

    [Fact]
    public async Task AdminThemes_RequiresAuth()
    {
        HttpResponseMessage response = await _anonClient.PostAsJsonAsync(
            "/api/v1/admin/themes",
            new
            {
                Name = "Unauthorized",
                IsActive = false
            }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task AdminTemplates_RequiresAuth()
    {
        HttpResponseMessage response = await _anonClient.PostAsJsonAsync(
            "/api/v1/admin/login-page-templates",
            new
            {
                Name = "Unauthorized",
                TemplateType = "Login",
                HtmlTemplate = "<html></html>",
                IsActive = false
            }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    // ── Helpers ───────────────────────────────────────────────────

    /// <summary>
    /// Creates a theme via the admin API and returns its ID.
    /// </summary>
    private async Task<Guid> CreateThemeAsync(
        string name,
        string? primaryColor = "#007bff",
        string? secondaryColor = null,
        string? fontFamily = null)
    {
        var request = new
        {
            Name = name,
            IsActive = true,
            PrimaryColor = primaryColor,
            SecondaryColor = secondaryColor,
            AccentColor = (string?)null,
            BackgroundColor = (string?)null,
            TextColor = (string?)null,
            ErrorColor = (string?)null,
            FontFamily = fontFamily
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/themes", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }

    /// <summary>
    /// Uploads a test asset to a theme and returns the asset ID.
    /// </summary>
    private async Task<Guid> UploadAssetAsync(Guid themeId)
    {
        var assetRequest = new
        {
            AssetType = "Logo",
            FileName = "logo.png",
            ContentType = "image/png",
            DataBase64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            $"/api/v1/admin/themes/{themeId}/assets", assetRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }

    /// <summary>
    /// Creates a login page template via the admin API and returns its ID.
    /// </summary>
    private async Task<Guid> CreateTemplateAsync(string name)
    {
        var request = new
        {
            Name = name,
            TemplateType = "Login",
            HtmlTemplate = "<html><body>Test</body></html>",
            IsActive = true
        };

        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/admin/login-page-templates", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("id").GetGuid();
    }
}
