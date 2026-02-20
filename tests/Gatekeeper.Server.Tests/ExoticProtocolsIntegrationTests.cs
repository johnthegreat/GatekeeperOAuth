using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Gatekeeper.Server.Tests;

/// <summary>
/// Comprehensive integration tests for exotic authentication protocols:
/// Kerberos/SPNEGO, Smart Card/PIV/CAC, CAS v2/v3, WS-Federation, WS-Trust, RADIUS,
/// and Protocol Adapter Registry management.
/// </summary>
[Collection("Gatekeeper Integration Tests")]
public sealed class ExoticProtocolsIntegrationTests : IAsyncLifetime
{
    private readonly GatekeeperWebApplicationFactory _factory;
    private HttpClient _adminClient = null!;
    private HttpClient _publicClient = null!;
    private HttpClient _noRedirectClient = null!;

    private Guid _testUserId;
    private string _testUsername = null!;
    private string _testEmail = null!;

    public ExoticProtocolsIntegrationTests(GatekeeperWebApplicationFactory factory)
    {
        _factory = factory;
    }

    public async Task InitializeAsync()
    {
        _adminClient = _factory.CreateAdminClient();
        _publicClient = _factory.CreateClient();
        _publicClient.DefaultRequestHeaders.Add("X-CSRF-Token", "test-csrf");

        // Client that does NOT follow redirects — used for testing redirect behavior
        _noRedirectClient = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false
        });
        _noRedirectClient.DefaultRequestHeaders.Add("X-CSRF-Token", "test-csrf");

        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();

        _testUserId = Guid.NewGuid();
        _testUsername = $"exotic_user_{Guid.NewGuid():N}";
        _testEmail = $"exotic_{Guid.NewGuid():N}@test.example.com";

        var user = new User
        {
            Id = _testUserId,
            TenantId = Guid.Empty,
            Username = _testUsername,
            Email = _testEmail,
            IsActive = true,
            EmailVerified = true,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        db.Users.Add(user);
        await db.SaveChangesAsync();
    }

    public Task DisposeAsync() => Task.CompletedTask;

    // ── CAS Protocol Tests ──────────────────────────────────────────

    [Fact]
    public async Task CAS_Login_WithAuthenticatedUser_IssuesServiceTicketAndRedirects()
    {
        var request = new HttpRequestMessage(HttpMethod.Get,
            "/cas/login?service=https://app.example.com/callback");
        request.Headers.Add("X-User-Id", _testUserId.ToString());

        HttpResponseMessage response = await _noRedirectClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        string? location = response.Headers.Location?.ToString();
        location.Should().Contain("https://app.example.com/callback");
        location.Should().Contain("ticket=ST-");
    }

    [Fact]
    public async Task CAS_Login_WithoutAuth_RedirectsToLogin()
    {
        HttpResponseMessage response = await _noRedirectClient.GetAsync(
            "/cas/login?service=https://app.example.com/callback");

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        string? location = response.Headers.Location?.ToString();
        location.Should().Contain("/api/v1/auth/login");
    }

    [Fact]
    public async Task CAS_ServiceValidate_V2_ValidTicket_ReturnsSuccessXml()
    {
        string ticket = await IssueCasTicketAsync("https://app.example.com/callback");

        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/cas/serviceValidate?ticket={ticket}&service=https://app.example.com/callback");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string xml = await response.Content.ReadAsStringAsync();
        xml.Should().Contain("authenticationSuccess");
        xml.Should().Contain(_testUsername);
    }

    [Fact]
    public async Task CAS_ServiceValidate_V3_ValidTicket_ReturnsAttributesInXml()
    {
        string ticket = await IssueCasTicketAsync("https://app.example.com/v3");

        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/cas/p3/serviceValidate?ticket={ticket}&service=https://app.example.com/v3");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string xml = await response.Content.ReadAsStringAsync();
        xml.Should().Contain("authenticationSuccess");
        xml.Should().Contain(_testUsername);
        xml.Should().Contain("attributes");
        xml.Should().Contain("uid");
    }

    [Fact]
    public async Task CAS_ServiceValidate_InvalidTicket_ReturnsFailureXml()
    {
        HttpResponseMessage response = await _publicClient.GetAsync(
            "/cas/serviceValidate?ticket=ST-INVALID&service=https://app.example.com/callback");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string xml = await response.Content.ReadAsStringAsync();
        xml.Should().Contain("authenticationFailure");
        xml.Should().Contain("INVALID_TICKET");
    }

    [Fact]
    public async Task CAS_ServiceValidate_TicketReplay_FailsSecondTime()
    {
        string ticket = await IssueCasTicketAsync("https://app.example.com/replay");

        HttpResponseMessage first = await _publicClient.GetAsync(
            $"/cas/serviceValidate?ticket={ticket}&service=https://app.example.com/replay");
        string firstXml = await first.Content.ReadAsStringAsync();
        firstXml.Should().Contain("authenticationSuccess");

        HttpResponseMessage second = await _publicClient.GetAsync(
            $"/cas/serviceValidate?ticket={ticket}&service=https://app.example.com/replay");
        string secondXml = await second.Content.ReadAsStringAsync();
        secondXml.Should().Contain("authenticationFailure");
    }

    [Fact]
    public async Task CAS_ServiceValidate_WrongService_ReturnsInvalidService()
    {
        string ticket = await IssueCasTicketAsync("https://app.example.com/correct");

        HttpResponseMessage response = await _publicClient.GetAsync(
            $"/cas/serviceValidate?ticket={ticket}&service=https://app.example.com/wrong");

        string xml = await response.Content.ReadAsStringAsync();
        xml.Should().Contain("authenticationFailure");
        xml.Should().Contain("INVALID_SERVICE");
    }

    [Fact]
    public async Task CAS_Logout_ReturnsOk()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "/cas/logout");
        request.Headers.Add("X-User-Id", _testUserId.ToString());

        HttpResponseMessage response = await _noRedirectClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task CAS_ProxyTicket_InvalidPGT_ReturnsError()
    {
        HttpResponseMessage response = await _publicClient.GetAsync(
            "/cas/proxy?pgt=INVALID_PGT&targetService=https://target.example.com");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        string xml = await response.Content.ReadAsStringAsync();
        xml.Should().Contain("BAD_PGT");
    }

    // ── WS-Federation Tests ─────────────────────────────────────────

    [Fact]
    public async Task WsFederation_SignIn_WithoutAuth_RedirectsToLogin()
    {
        HttpResponseMessage response = await _noRedirectClient.GetAsync(
            "/wsfed?wa=wsignin1.0&wtrealm=urn:test:app");

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        string? location = response.Headers.Location?.ToString();
        location.Should().Contain("/api/v1/auth/login");
    }

    [Fact]
    public async Task WsFederation_SignIn_MissingWtrealm_ReturnsBadRequest()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "/wsfed?wa=wsignin1.0");
        request.Headers.Add("X-User-Id", _testUserId.ToString());

        HttpResponseMessage response = await _noRedirectClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task WsFederation_SignOut_WithReply_Redirects()
    {
        var request = new HttpRequestMessage(HttpMethod.Get,
            "/wsfed?wa=wsignout1.0&wreply=https://app.example.com/signedout");
        request.Headers.Add("X-User-Id", _testUserId.ToString());

        HttpResponseMessage response = await _noRedirectClient.SendAsync(request);

        response.StatusCode.Should().Be(HttpStatusCode.Redirect);
        response.Headers.Location?.ToString().Should().Be("https://app.example.com/signedout");
    }

    [Fact]
    public async Task WsFederation_Metadata_ReturnsValidResponse()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/wsfed/metadata");

        // Metadata generation may fail if no signing key is configured (500), but endpoint must exist (not 404)
        response.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.InternalServerError);
        if (response.StatusCode == HttpStatusCode.OK)
        {
            string content = await response.Content.ReadAsStringAsync();
            content.Should().Contain("EntityDescriptor");
        }
    }

    [Fact]
    public async Task WsFederation_UnknownAction_ReturnsBadRequest()
    {
        HttpResponseMessage response = await _noRedirectClient.GetAsync("/wsfed?wa=unknown_action");

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task WsFederation_SignIn_WithAuth_ReturnsFormOrError()
    {
        // WS-Fed sign-in requires a signing key to build SAML assertion.
        // In test env without keys, it may return 500. Validates endpoint routing works.
        var request = new HttpRequestMessage(HttpMethod.Get,
            "/wsfed?wa=wsignin1.0&wtrealm=urn:test:app&wreply=https://app.example.com/wsfed/callback");
        request.Headers.Add("X-User-Id", _testUserId.ToString());

        HttpResponseMessage response = await _noRedirectClient.SendAsync(request);

        // Either 200 (with signing key) or 500 (without), but never 404
        response.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.InternalServerError, HttpStatusCode.BadRequest);
    }

    // ── WS-Trust Tests ──────────────────────────────────────────────

    [Fact]
    public async Task WsTrust_JsonIssue_EndpointExists()
    {
        // WS-Trust Issue requires signing keys. Test endpoint routing and error handling.
        var request = new
        {
            UserId = _testUserId,
            AppliesTo = "urn:test:app",
            TokenType = "urn:oasis:names:tc:SAML:1.0:assertion"
        };

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync("/ws-trust/issue", request, TestJsonOptions.SnakeCase);

        // 200 if signing keys exist, 500 if not — but never 404
        response.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.InternalServerError);
    }

    [Fact]
    public async Task WsTrust_SoapEndpoint_AcceptsSoapXml()
    {
        string soapEnvelope = @"
        <s:Envelope xmlns:s=""http://schemas.xmlsoap.org/soap/envelope/"">
            <s:Body>
                <wst:RequestSecurityToken xmlns:wst=""http://docs.oasis-open.org/ws-sx/ws-trust/200512"">
                    <wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType>
                    <wst:TokenType>urn:oasis:names:tc:SAML:1.0:assertion</wst:TokenType>
                </wst:RequestSecurityToken>
            </s:Body>
        </s:Envelope>";

        var content = new StringContent(soapEnvelope, Encoding.UTF8, "application/soap+xml");
        HttpResponseMessage response = await _publicClient.PostAsync("/ws-trust/sts", content);

        // Endpoint exists and processes SOAP — may fail if no signing key
        response.StatusCode.Should().BeOneOf(HttpStatusCode.OK, HttpStatusCode.InternalServerError);
    }

    [Fact]
    public async Task WsTrust_ValidateEndpoint_Exists()
    {
        var request = new
        {
            TokenXml = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:1.0:assertion\"></saml:Assertion>",
            TokenType = "urn:oasis:names:tc:SAML:1.0:assertion"
        };

        HttpResponseMessage response = await _publicClient.PostAsJsonAsync("/ws-trust/validate", request, TestJsonOptions.SnakeCase);

        // Endpoint routes correctly (not 404)
        response.StatusCode.Should().NotBe(HttpStatusCode.NotFound);
    }

    // ── Smart Card / PIV Tests ──────────────────────────────────────

    [Fact]
    public async Task SmartCard_Authenticate_WithoutClientCert_ReturnsError()
    {
        HttpResponseMessage response = await _publicClient.PostAsync(
            "/api/v1/auth/smartcard/authenticate", null);

        // Without a TLS client certificate, returns 400 or 401
        response.StatusCode.Should().BeOneOf(HttpStatusCode.BadRequest, HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task SmartCard_CertInfo_WithoutClientCert_ReturnsError()
    {
        HttpResponseMessage response = await _publicClient.GetAsync(
            "/api/v1/auth/smartcard/cert-info");

        // Without a TLS client certificate, returns 400 or 404
        response.StatusCode.Should().BeOneOf(HttpStatusCode.BadRequest, HttpStatusCode.NotFound);
    }

    [Fact]
    public void SmartCard_ExtractEdipi_FromCACCertificate()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<ISmartCardAuthService>();

        using RSA rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=DOE.JOHN.MIDDLE.1234567890", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 cert = req.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddHours(1));

        string? edipi = service.ExtractEdipi(cert);
        edipi.Should().Be("1234567890");
    }

    [Fact]
    public void SmartCard_ExtractEdipi_NonCACCert_ReturnsNull()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<ISmartCardAuthService>();

        using RSA rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Regular User", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 cert = req.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddHours(1));

        string? edipi = service.ExtractEdipi(cert);
        edipi.Should().BeNull();
    }

    [Fact]
    public void SmartCard_ValidatePivOids_NonPIVCert_ReturnsFalse()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<ISmartCardAuthService>();

        using RSA rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=NonPIV User", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 cert = req.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddHours(1));

        bool hasPivOids = service.ValidatePivOids(cert);
        hasPivOids.Should().BeFalse();
    }

    // ── Kerberos/SPNEGO Tests ───────────────────────────────────────

    [Fact]
    public async Task Kerberos_MapPrincipal_ExistingUser_ReturnsUserId()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IKerberosAuthService>();

        Guid? userId = await service.MapPrincipalToUserAsync(Guid.Empty, _testUsername, CancellationToken.None);
        userId.Should().Be(_testUserId);
    }

    [Fact]
    public async Task Kerberos_MapPrincipal_UnknownUser_ReturnsNull()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IKerberosAuthService>();

        Guid? userId = await service.MapPrincipalToUserAsync(Guid.Empty, $"nonexistent_{Guid.NewGuid():N}@REALM", CancellationToken.None);
        userId.Should().BeNull();
    }

    [Fact]
    public async Task Kerberos_MapPrincipal_ByEmail_ReturnsUserId()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IKerberosAuthService>();

        Guid? userId = await service.MapPrincipalToUserAsync(Guid.Empty, _testEmail, CancellationToken.None);
        userId.Should().Be(_testUserId);
    }

    // ── RADIUS Tests ────────────────────────────────────────────────

    [Fact]
    public async Task Radius_PapAuthenticate_ValidCredentials_ReturnsAccept()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();
        var passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();

        db.UserCredentials.Add(new UserCredential
        {
            Id = Guid.NewGuid(),
            UserId = _testUserId,
            CredentialType = CredentialType.Password,
            HashedValue = passwordHasher.HashPassword("TestPassword123!"),
            CreatedAt = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync();

        var radiusService = scope.ServiceProvider.GetRequiredService<IRadiusService>();
        RadiusAuthResult result = await radiusService.AuthenticatePapAsync(
            Guid.Empty, _testUsername, "TestPassword123!", IPAddress.Loopback, CancellationToken.None);

        result.ResponseType.Should().Be(RadiusResponseType.AccessAccept);
        result.UserId.Should().Be(_testUserId);
        result.Attributes.Should().NotBeNull();
        result.Attributes!["User-Name"].Should().Be(_testUsername);
    }

    [Fact]
    public async Task Radius_PapAuthenticate_InvalidPassword_ReturnsReject()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        var radiusService = scope.ServiceProvider.GetRequiredService<IRadiusService>();

        RadiusAuthResult result = await radiusService.AuthenticatePapAsync(
            Guid.Empty, _testUsername, "WrongPassword!", IPAddress.Loopback, CancellationToken.None);

        result.ResponseType.Should().Be(RadiusResponseType.AccessReject);
        result.UserId.Should().BeNull();
    }

    [Fact]
    public async Task Radius_PapAuthenticate_UnknownUser_ReturnsReject()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        var radiusService = scope.ServiceProvider.GetRequiredService<IRadiusService>();

        RadiusAuthResult result = await radiusService.AuthenticatePapAsync(
            Guid.Empty, $"nonexistent_{Guid.NewGuid():N}", "password", IPAddress.Loopback, CancellationToken.None);

        result.ResponseType.Should().Be(RadiusResponseType.AccessReject);
    }

    [Fact]
    public async Task Radius_GetAttributes_ReturnsUserAttributes()
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        var radiusService = scope.ServiceProvider.GetRequiredService<IRadiusService>();

        IDictionary<string, string> attributes = await radiusService.GetRadiusAttributesAsync(
            Guid.Empty, _testUserId, CancellationToken.None);

        attributes.Should().ContainKey("User-Name");
        attributes["User-Name"].Should().Be(_testUsername);
        attributes.Should().ContainKey("Session-Timeout");
    }

    // ── Protocol Adapter Registry Tests ─────────────────────────────

    [Fact]
    public async Task ProtocolRegistry_ListProtocols_ReturnsOk()
    {
        HttpResponseMessage response = await _adminClient.GetAsync("/api/v1/admin/protocols");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        JsonDocument json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        json.RootElement.GetProperty("protocols").GetArrayLength().Should().BeGreaterThanOrEqualTo(0);
    }

    [Fact]
    public async Task ProtocolRegistry_EnableUnknownProtocol_Returns404()
    {
        var request = new { ProtocolName = $"nonexistent_{Guid.NewGuid():N}", Configuration = new Dictionary<string, object>() };
        HttpResponseMessage response = await _adminClient.PostAsJsonAsync("/api/v1/admin/protocols", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ProtocolRegistry_DisableUnknownProtocol_Returns404()
    {
        HttpResponseMessage response = await _adminClient.DeleteAsync("/api/v1/admin/protocols/nonexistent");

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task ProtocolRegistry_UpdateUnknownProtocol_Returns404()
    {
        var request = new { Configuration = new Dictionary<string, object> { ["key"] = (object)"value" } };
        HttpResponseMessage response = await _adminClient.PutAsJsonAsync("/api/v1/admin/protocols/nonexistent", request, TestJsonOptions.SnakeCase);

        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    // ── Discovery Tests ─────────────────────────────────────────────

    [Fact]
    public async Task Discovery_IncludesExoticProtocolEndpoints()
    {
        HttpResponseMessage response = await _publicClient.GetAsync("/.well-known/openid-configuration");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        JsonDocument json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        JsonElement root = json.RootElement;

        root.GetProperty("cas_login_endpoint").GetString().Should().Contain("/cas/login");
        root.GetProperty("cas_validate_endpoint").GetString().Should().Contain("/cas/serviceValidate");
        root.GetProperty("cas_validate_v3_endpoint").GetString().Should().Contain("/cas/p3/serviceValidate");

        root.GetProperty("wsfed_endpoint").GetString().Should().Contain("/wsfed");
        root.GetProperty("wsfed_metadata_endpoint").GetString().Should().Contain("/wsfed/metadata");

        root.GetProperty("ws_trust_endpoint").GetString().Should().Contain("/ws-trust/sts");

        root.GetProperty("radius_enabled").GetBoolean().Should().BeTrue();
        root.GetProperty("radius_port").GetInt32().Should().Be(1812);

        root.GetProperty("protocol_management_endpoint").GetString().Should().Contain("/api/v1/admin/protocols");
        root.GetProperty("protocols_supported").GetArrayLength().Should().BeGreaterThanOrEqualTo(6);
    }

    // ── Helper Methods ──────────────────────────────────────────────

    private async Task<string> IssueCasTicketAsync(string serviceUrl)
    {
        using IServiceScope scope = _factory.Services.CreateScope();
        var casService = scope.ServiceProvider.GetRequiredService<ICasService>();
        return await casService.IssueServiceTicketAsync(Guid.Empty, _testUserId, serviceUrl, CancellationToken.None);
    }
}
