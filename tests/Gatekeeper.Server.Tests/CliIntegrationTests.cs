using System.Net;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests that verify the HTTP endpoints exercised by the Gatekeeper CLI tool.
/// These tests use the shared <see cref="GatekeeperWebApplicationFactory"/> and do not
/// invoke the CLI binary directly; they confirm the server-side contracts are stable.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class CliIntegrationTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _client;

    /// <summary>
    /// Initialises the test class with the shared application factory.
    /// </summary>
    /// <param name="factory">Shared WebApplicationFactory fixture.</param>
    public CliIntegrationTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _client = factory.CreateAdminClient();
    }

    // -------------------------------------------------------------------------
    // health
    // -------------------------------------------------------------------------

    /// <summary>
    /// The /health endpoint must return 200 OK — this is what <c>gatekeeper health</c> polls.
    /// </summary>
    [Fact]
    public async Task HealthEndpoint_ReturnsOk()
    {
        HttpResponseMessage response = await _client.GetAsync("/health");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    // -------------------------------------------------------------------------
    // config show
    // -------------------------------------------------------------------------

    /// <summary>
    /// The OpenID Connect discovery document must be accessible — used by <c>gatekeeper config show</c>.
    /// </summary>
    [Fact]
    public async Task DiscoveryEndpoint_ReturnsConfiguration()
    {
        HttpResponseMessage response = await _client.GetAsync("/.well-known/openid-configuration");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string body = await response.Content.ReadAsStringAsync();
        body.Should().Contain("issuer");
    }

    // -------------------------------------------------------------------------
    // client list
    // -------------------------------------------------------------------------

    /// <summary>
    /// The admin clients list endpoint must respond with 200 OK when a valid API key is supplied —
    /// this validates the path used by <c>gatekeeper client list</c>.
    /// </summary>
    [Fact]
    public async Task ClientListEndpoint_WithValidApiKey_ReturnsOk()
    {
        HttpResponseMessage response = await _client.GetAsync("/api/v1/clients?page=1&pageSize=20");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    /// <summary>
    /// Calling the admin clients endpoint without an API key must be rejected —
    /// confirming the CLI must supply <c>--api-key</c>.
    /// </summary>
    [Fact]
    public async Task ClientListEndpoint_WithoutApiKey_ReturnsUnauthorized()
    {
        using HttpClient publicClient = _factory.CreatePublicClient();

        HttpResponseMessage response = await publicClient.GetAsync("/api/v1/clients?page=1&pageSize=20");

        response.StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden);
    }

    // -------------------------------------------------------------------------
    // user list
    // -------------------------------------------------------------------------

    /// <summary>
    /// The admin users list endpoint must respond with 200 OK when a valid API key is supplied —
    /// this validates the path used by <c>gatekeeper user list</c>.
    /// </summary>
    [Fact]
    public async Task UserListEndpoint_WithValidApiKey_ReturnsOk()
    {
        HttpResponseMessage response = await _client.GetAsync("/api/v1/users?page=1&pageSize=20");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    /// <summary>
    /// User search by email must be accepted — validates <c>gatekeeper user search --email</c>.
    /// </summary>
    [Fact]
    public async Task UserSearchEndpoint_ByEmail_ReturnsOk()
    {
        string encodedEmail = Uri.EscapeDataString("nonexistent@example.com");
        HttpResponseMessage response = await _client.GetAsync($"/api/v1/users?email={encodedEmail}");

        // Either 200 (empty list) or 404 (not found) are acceptable; must not be 5xx.
        ((int)response.StatusCode).Should().BeLessThan(500);
    }

    // -------------------------------------------------------------------------
    // token issue (client_credentials)
    // -------------------------------------------------------------------------

    /// <summary>
    /// Submitting an invalid client_credentials request must return a 400 Bad Request or
    /// 401 Unauthorized OAuth error — confirming the /connect/token path is reachable
    /// as used by <c>gatekeeper token issue</c>.
    /// </summary>
    [Fact]
    public async Task TokenEndpoint_WithBadCredentials_ReturnsBadRequestOrUnauthorized()
    {
        using HttpClient publicClient = _factory.CreatePublicClient();

        var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = "nonexistent-client",
            ["client_secret"] = "wrong-secret",
        });

        HttpResponseMessage response = await publicClient.PostAsync("/connect/token", form);

        response.StatusCode.Should().BeOneOf(
            HttpStatusCode.BadRequest,
            HttpStatusCode.Unauthorized);
    }
}
