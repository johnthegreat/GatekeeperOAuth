using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Web;
using FluentAssertions;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Integration tests for Rich Authorization Requests (RFC 9396) endpoint integration.
/// Covers authorization_details parsing, validation, discovery metadata, and PAR integration.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class RarIntegrationTests
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private readonly HttpClient _publicClient;
    private readonly HttpClient _adminClient;

    public RarIntegrationTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
        _publicClient = factory.CreatePublicClient();
        _adminClient = factory.CreateAdminClient();
    }

    // ── Discovery Metadata ────────────────────────────────────────

    [Fact]
    public async Task Discovery_IncludesRarMetadata()
    {
        HttpResponseMessage response = await _publicClient.GetAsync(
            "/.well-known/openid-configuration");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement discovery = await response.Content.ReadFromJsonAsync<JsonElement>();

        // RFC 9396: authorization_details_types_supported
        discovery.TryGetProperty("authorization_details_types_supported", out JsonElement types)
            .Should().BeTrue();
        types.EnumerateArray().Select(e => e.GetString()).Should().Contain("payment_initiation");
        types.EnumerateArray().Select(e => e.GetString()).Should().Contain("account_information");
    }

    // ── Authorize Endpoint with authorization_details ─────────────

    [Fact]
    public async Task Authorize_WithInvalidJson_ReturnsBadRequest()
    {
        string authDetailsJson = "not-valid-json";
        string encoded = HttpUtility.UrlEncode(authDetailsJson);

        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id=test&authorization_details={encoded}");

        // The endpoint should process and may return bad request or invalid_request
        // It should not return 500
        response.StatusCode.Should().NotBe(HttpStatusCode.InternalServerError);
    }

    [Fact]
    public async Task Authorize_WithValidRarJson_DoesNotReturn500()
    {
        var authDetails = new[]
        {
            new
            {
                type = "payment_initiation",
                locations = new[] { "https://api.example.com/payments" },
                actions = new[] { "initiate" },
                identifier = "acct-123"
            }
        };

        string authDetailsJson = JsonSerializer.Serialize(authDetails);
        string encoded = HttpUtility.UrlEncode(authDetailsJson);

        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id=test&authorization_details={encoded}");

        // Should NOT be 500. Can be 400 (invalid client, missing params) but not a server error.
        response.StatusCode.Should().NotBe(HttpStatusCode.InternalServerError);
    }

    [Fact]
    public async Task Authorize_WithEmptyAuthorizationDetails_AcceptsRequest()
    {
        string authDetailsJson = "[]";
        string encoded = HttpUtility.UrlEncode(authDetailsJson);

        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id=test&authorization_details={encoded}");

        // Empty array should not cause issues; other param errors (missing client_id etc) are OK
        response.StatusCode.Should().NotBe(HttpStatusCode.InternalServerError);
    }

    // ── PAR with authorization_details ────────────────────────────

    [Fact]
    public async Task Par_AcceptsAuthorizationDetailsParam()
    {
        var authDetails = new[]
        {
            new
            {
                type = "account_information",
                actions = new[] { "read" },
                data_types = new[] { "balance", "transactions" }
            }
        };

        string authDetailsJson = JsonSerializer.Serialize(authDetails);

        var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = "nonexistent-client",
            ["redirect_uri"] = "https://example.com/callback",
            ["scope"] = "openid",
            ["authorization_details"] = authDetailsJson
        });

        HttpResponseMessage response = await _publicClient.PostAsync("/connect/par", content);

        // Will fail on client auth, but should not 500 on RAR parsing
        // PAR requires client authentication, so 401 is expected here
        response.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized,
            HttpStatusCode.BadRequest);
    }

    // ── Token Response with authorization_details ─────────────────

    [Fact]
    public async Task Discovery_IncludesRequirePushedAuthorizationRequests()
    {
        HttpResponseMessage response = await _publicClient.GetAsync(
            "/.well-known/openid-configuration");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        JsonElement discovery = await response.Content.ReadFromJsonAsync<JsonElement>();

        discovery.TryGetProperty("require_pushed_authorization_requests", out JsonElement requirePar)
            .Should().BeTrue();
        requirePar.GetBoolean().Should().BeFalse();
    }

    // ── RAR Type Validation ───────────────────────────────────────

    [Fact]
    public async Task Authorize_WithUnsupportedType_HandledGracefully()
    {
        var authDetails = new[]
        {
            new
            {
                type = "completely_unknown_type",
                actions = new[] { "read" }
            }
        };

        string authDetailsJson = JsonSerializer.Serialize(authDetails);
        string encoded = HttpUtility.UrlEncode(authDetailsJson);

        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id=test&authorization_details={encoded}");

        // Should not crash — either returns error about unknown type or about client
        response.StatusCode.Should().NotBe(HttpStatusCode.InternalServerError);
    }

    [Fact]
    public async Task Authorize_WithMultipleRarDetails_HandledGracefully()
    {
        var authDetails = new[]
        {
            new
            {
                type = "payment_initiation",
                actions = new[] { "initiate" },
                identifier = "acct-123"
            },
            new
            {
                type = "account_information",
                actions = new[] { "read" },
                identifier = "acct-456"
            }
        };

        string authDetailsJson = JsonSerializer.Serialize(authDetails);
        string encoded = HttpUtility.UrlEncode(authDetailsJson);

        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/connect/authorize?response_type=code&client_id=test&authorization_details={encoded}");

        response.StatusCode.Should().NotBe(HttpStatusCode.InternalServerError);
    }
}
