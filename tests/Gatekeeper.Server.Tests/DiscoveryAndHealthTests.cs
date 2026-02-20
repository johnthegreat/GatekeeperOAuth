using System.Text.Json;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for OIDC discovery, JWKS, and health check endpoints.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class DiscoveryAndHealthTests
{
    private readonly HttpClient _client;

    public DiscoveryAndHealthTests(GatekeeperWebApplicationFactory factory)
    {
        _client = factory.CreateClient();
    }

    [Fact]
    public async Task OpenIdConfiguration_ReturnsExpectedFields()
    {
        HttpResponseMessage response = await _client.GetAsync("/.well-known/openid-configuration");

        response.StatusCode.Should().Be(System.Net.HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.GetProperty("issuer").GetString().Should().Be(GatekeeperWebApplicationFactory.TestIssuer);
        root.GetProperty("token_endpoint").GetString().Should().Contain("/connect/token");
        root.GetProperty("revocation_endpoint").GetString().Should().Contain("/connect/revoke");
        root.GetProperty("introspection_endpoint").GetString().Should().Contain("/connect/introspect");
        root.GetProperty("jwks_uri").GetString().Should().Contain("/.well-known/jwks");
        root.GetProperty("grant_types_supported").GetArrayLength().Should().BeGreaterThan(0);
        root.GetProperty("token_endpoint_auth_methods_supported").GetArrayLength().Should().BeGreaterThan(0);
    }

    [Fact]
    public async Task Jwks_ReturnsValidStructure()
    {
        HttpResponseMessage response = await _client.GetAsync("/.well-known/jwks");

        response.StatusCode.Should().Be(System.Net.HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        root.TryGetProperty("keys", out JsonElement keys).Should().BeTrue();
        keys.ValueKind.Should().Be(JsonValueKind.Array);
    }

    [Fact]
    public async Task HealthLive_Returns200()
    {
        HttpResponseMessage response = await _client.GetAsync("/health/live");

        response.StatusCode.Should().Be(System.Net.HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("status").GetString().Should().Be("healthy");
    }

    [Fact]
    public async Task HealthReady_Returns200()
    {
        HttpResponseMessage response = await _client.GetAsync("/health/ready");

        response.StatusCode.Should().Be(System.Net.HttpStatusCode.OK);

        string json = await response.Content.ReadAsStringAsync();
        using JsonDocument doc = JsonDocument.Parse(json);
        doc.RootElement.GetProperty("status").GetString().Should().Be("healthy");
    }
}
