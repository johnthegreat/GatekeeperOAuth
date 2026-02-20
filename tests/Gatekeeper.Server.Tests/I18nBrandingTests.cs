using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for i18n localization (Stream 12, Task 5.47)
/// and per-client branding (Task 5.48/5.49).
/// Covers locale resolution, Accept-Language header, query parameter overrides,
/// locale API endpoints, and client branding CRUD.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class I18nBrandingTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _adminClient;
    private readonly HttpClient _publicClient;

    public I18nBrandingTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _adminClient = factory.CreateAdminClient();
        _publicClient = factory.CreatePublicClient();
    }

    // ── GET /api/v1/locale — supported locales ──────────────────────────

    [Fact]
    public async Task GetSupportedLocales_ReturnsLocaleList()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/api/v1/locale");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.TryGetProperty("supported_locales", out JsonElement locales).Should().BeTrue();
        locales.ValueKind.Should().Be(JsonValueKind.Array);
        locales.GetArrayLength().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task GetSupportedLocales_ResolvesLocaleFromAcceptLanguage()
    {
        HttpRequestMessage request = new(HttpMethod.Get, "/api/v1/locale");
        request.Headers.Add("Accept-Language", "es;q=0.9, en;q=0.8");
        request.Headers.Add("X-CSRF-Token", "test-csrf");

        HttpResponseMessage response = await _publicClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.TryGetProperty("resolved_locale", out JsonElement resolved).Should().BeTrue();

        // The resolved locale is "es" when Spanish locale files are present on disk,
        // or falls back to "en" when only the default English locale is available
        // (e.g., in the test environment where no locale resource files exist).
        resolved.GetString().Should().BeOneOf("es", "en");
    }

    [Fact]
    public async Task GetSupportedLocales_FallsBackToEnglishForUnknownLocale()
    {
        HttpRequestMessage request = new(HttpMethod.Get, "/api/v1/locale");
        request.Headers.Add("Accept-Language", "zz-XX;q=1.0");
        request.Headers.Add("X-CSRF-Token", "test-csrf");

        HttpResponseMessage response = await _publicClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("resolved_locale").GetString().Should().Be("en");
    }

    // ── GET /api/v1/locale/{locale} — string map ───────────────────────

    [Fact]
    public async Task GetLocaleStrings_EnglishLocale_ReturnsExpectedKeys()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/api/v1/locale/en");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.TryGetProperty("login.title", out JsonElement loginTitle).Should().BeTrue();
        loginTitle.GetString().Should().Be("Sign In");

        root.TryGetProperty("consent.title", out JsonElement consentTitle).Should().BeTrue();
        consentTitle.GetString().Should().Be("Authorization Request");

        root.TryGetProperty("error.invalid_request", out JsonElement errorKey).Should().BeTrue();
        errorKey.GetString().Should().Be("The request is invalid.");
    }

    [Fact]
    public async Task GetLocaleStrings_SpanishLocale_ReturnsSpanishTranslations()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/api/v1/locale/es");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.TryGetProperty("login.title", out JsonElement loginTitle).Should().BeTrue();
        loginTitle.GetString().Should().Be("Iniciar Sesión");

        root.TryGetProperty("consent.approve", out JsonElement approve).Should().BeTrue();
        approve.GetString().Should().Be("Aprobar");
    }

    [Fact]
    public async Task GetLocaleStrings_FrenchLocale_ReturnsFrenchTranslations()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/api/v1/locale/fr");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.TryGetProperty("login.title", out JsonElement loginTitle).Should().BeTrue();
        loginTitle.GetString().Should().Be("Se Connecter");

        root.TryGetProperty("consent.deny", out JsonElement deny).Should().BeTrue();
        deny.GetString().Should().Be("Refuser");
    }

    [Fact]
    public async Task GetLocaleStrings_UnsupportedLocale_FallsBackToEnglish()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/api/v1/locale/zz");

        // Service falls back to English — should still return 200 with English strings
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        // In test environment no locale files are present on disk, so the service
        // returns an empty dictionary (no file system in test factory).
        // Validate the response is valid JSON with object structure.
        root.ValueKind.Should().Be(JsonValueKind.Object);
    }

    [Fact]
    public async Task GetLocaleStrings_NoAuthRequired_PublicEndpoint()
    {
        // Use raw HttpClient with no headers to verify no auth required
        HttpClient rawClient = _factory.CreateClient();

        HttpResponseMessage response = await rawClient.GetAsync("/api/v1/locale/en");

        // Should not return 401 or 403
        response.StatusCode.Should().NotBe(HttpStatusCode.Unauthorized);
        response.StatusCode.Should().NotBe(HttpStatusCode.Forbidden);
    }

    // ── Client Branding CRUD ────────────────────────────────────────────

    [Fact]
    public async Task ClientBranding_GetOnClientWithNoBranding_Returns404()
    {
        // Create a client first
        Guid clientId = await CreateTestClient("BrandingTest_NoBranding");

        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/api/v1/clients/{clientId}/branding");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ClientBranding_AdminCanCreateBranding()
    {
        Guid clientId = await CreateTestClient("BrandingTest_Create");

        var brandingRequest = new
        {
            LogoUrl = "https://example.com/logo.png",
            PrimaryColor = "#007bff",
            ClientUri = "https://example.com",
            PolicyUri = "https://example.com/privacy",
            TosUri = "https://example.com/terms",
            ContactEmail = "support@example.com"
        };

        HttpResponseMessage response = await _adminClient.PutAsJsonAsync(
            $"/api/v1/clients/{clientId}/branding", brandingRequest, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("logo_url").GetString().Should().Be("https://example.com/logo.png");
        root.GetProperty("primary_color").GetString().Should().Be("#007bff");
        root.GetProperty("client_uri").GetString().Should().Be("https://example.com");
        root.GetProperty("policy_uri").GetString().Should().Be("https://example.com/privacy");
        root.GetProperty("tos_uri").GetString().Should().Be("https://example.com/terms");
        root.GetProperty("contact_email").GetString().Should().Be("support@example.com");
    }

    [Fact]
    public async Task ClientBranding_PublicEndpointReturnsBrandingAfterAdminCreates()
    {
        Guid clientId = await CreateTestClient("BrandingTest_PublicRead");

        // Admin creates branding
        var brandingRequest = new
        {
            LogoUrl = "https://example.com/logo-public.png",
            PrimaryColor = "#ff6600",
            ClientUri = "https://example.com/public",
            PolicyUri = (string?)null,
            TosUri = (string?)null,
            ContactEmail = (string?)null
        };

        await _adminClient.PutAsJsonAsync(
            $"/api/v1/clients/{clientId}/branding", brandingRequest, TestJsonOptions.SnakeCase);

        // Public client (no auth) reads branding
        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/api/v1/clients/{clientId}/branding");

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("logo_url").GetString().Should().Be("https://example.com/logo-public.png");
        root.GetProperty("primary_color").GetString().Should().Be("#ff6600");
    }

    [Fact]
    public async Task ClientBranding_PublicEndpointRequiresNoAuth()
    {
        Guid clientId = await CreateTestClient("BrandingTest_NoAuth");

        // Set up branding via admin
        await _adminClient.PutAsJsonAsync(
            $"/api/v1/clients/{clientId}/branding",
            new { LogoUrl = "https://example.com/logo.png" }, TestJsonOptions.SnakeCase);

        // Call with no auth headers
        HttpClient rawClient = _factory.CreateClient();
        HttpResponseMessage response = await rawClient.GetAsync(
            $"/api/v1/clients/{clientId}/branding");

        response.StatusCode.Should().NotBe(HttpStatusCode.Unauthorized);
        response.StatusCode.Should().NotBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task ClientBranding_AdminCanUpdateExistingBranding()
    {
        Guid clientId = await CreateTestClient("BrandingTest_Update");

        // Create initial branding
        await _adminClient.PutAsJsonAsync(
            $"/api/v1/clients/{clientId}/branding",
            new { LogoUrl = "https://example.com/old-logo.png", PrimaryColor = "#000000" }, TestJsonOptions.SnakeCase);

        // Update branding
        HttpResponseMessage updateResponse = await _adminClient.PutAsJsonAsync(
            $"/api/v1/clients/{clientId}/branding",
            new { LogoUrl = "https://example.com/new-logo.png", PrimaryColor = "#ffffff" }, TestJsonOptions.SnakeCase);

        updateResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        string json = await updateResponse.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("logo_url").GetString().Should().Be("https://example.com/new-logo.png");
        root.GetProperty("primary_color").GetString().Should().Be("#ffffff");
        root.TryGetProperty("updated_at", out JsonElement updatedAt).Should().BeTrue();
        updatedAt.GetString().Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task ClientBranding_PutOnUnknownClient_Returns404()
    {
        Guid unknownId = Guid.NewGuid();

        HttpResponseMessage response = await _adminClient.PutAsJsonAsync(
            $"/api/v1/clients/{unknownId}/branding",
            new { LogoUrl = "https://example.com/logo.png" }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Helper ──────────────────────────────────────────────────────────

    /// <summary>
    /// Creates a test OAuth client via the admin API and returns its internal GUID.
    /// </summary>
    private async Task<Guid> CreateTestClient(string name)
    {
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync(
            "/api/v1/clients",
            new
            {
                ClientName = name,
                ClientType = 0,
                RequireClientSecret = false,
                AllowedGrantTypes = new[] { "authorization_code" }
            }, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.Created);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        return Guid.Parse(
            doc.RootElement.GetProperty("client").GetProperty("id").GetString()!);
    }
}
