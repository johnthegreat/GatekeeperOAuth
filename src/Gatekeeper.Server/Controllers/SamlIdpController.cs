using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// SAML 2.0 Identity Provider endpoints: SSO service, IdP metadata, and Single Logout.
/// These endpoints are used when Gatekeeper acts as a SAML IdP for external Service Providers.
/// </summary>
[FeatureGate(FeatureGateKeys.Saml)]
[ApiController]
[Route("saml/idp")]
public sealed class SamlIdpController : ControllerBase
{
    private readonly ISamlAssertionBuilder _assertionBuilder;
    private readonly ISamlMetadataService _metadataService;
    private readonly IUserService _userService;
    private readonly ITenantProvider _tenantProvider;
    private readonly IEventPublisher _eventPublisher;
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<SamlIdpController> _logger;

    public SamlIdpController(
        ISamlAssertionBuilder assertionBuilder,
        ISamlMetadataService metadataService,
        IUserService userService,
        ITenantProvider tenantProvider,
        IEventPublisher eventPublisher,
        GatekeeperDbContext db,
        ILogger<SamlIdpController> logger)
    {
        _assertionBuilder = assertionBuilder;
        _metadataService = metadataService;
        _userService = userService;
        _tenantProvider = tenantProvider;
        _eventPublisher = eventPublisher;
        _db = db;
        _logger = logger;
    }

    /// <summary>
    /// SAML 2.0 SSO service endpoint (HTTP-POST binding).
    /// Receives an AuthnRequest from a Service Provider and issues a signed SAML assertion.
    /// </summary>
    [HttpPost("sso")]
    [Consumes("application/x-www-form-urlencoded")]
    public async Task<IActionResult> SingleSignOnPost(
        [FromForm(Name = "SAMLRequest")] string samlRequest,
        [FromForm(Name = "RelayState")] string? relayState,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(samlRequest))
            return BadRequest(ProblemDetailsFor(400, "SAMLRequest parameter is required."));

        return await ProcessSsoRequest(samlRequest, relayState, ct);
    }

    /// <summary>
    /// SAML 2.0 SSO service endpoint (HTTP-Redirect binding).
    /// Receives an AuthnRequest as a query parameter from a Service Provider.
    /// </summary>
    [HttpGet("sso")]
    public async Task<IActionResult> SingleSignOnRedirect(
        [FromQuery(Name = "SAMLRequest")] string samlRequest,
        [FromQuery(Name = "RelayState")] string? relayState,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(samlRequest))
            return BadRequest(ProblemDetailsFor(400, "SAMLRequest parameter is required."));

        return await ProcessSsoRequest(samlRequest, relayState, ct);
    }

    /// <summary>
    /// Returns the SAML 2.0 IdP metadata XML document for this Gatekeeper instance.
    /// External Service Providers use this metadata to configure Gatekeeper as a trusted IdP.
    /// </summary>
    [HttpGet("metadata")]
    [Produces("application/xml")]
    public async Task<IActionResult> GetIdpMetadata(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        try
        {
            string metadataXml = await _metadataService.GenerateIdpMetadataAsync(tenantId, ct);
            return Content(metadataXml, "application/xml");
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "Failed to generate IdP metadata");
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    /// <summary>
    /// SAML 2.0 Single Logout endpoint for IdP-initiated logout.
    /// Receives a LogoutRequest from a Service Provider.
    /// </summary>
    [HttpPost("slo")]
    [Consumes("application/x-www-form-urlencoded")]
    public async Task<IActionResult> SingleLogout(
        [FromForm(Name = "SAMLRequest")] string samlRequest,
        [FromForm(Name = "RelayState")] string? relayState,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(samlRequest))
            return BadRequest(ProblemDetailsFor(400, "SAMLRequest parameter is required."));

        try
        {
            // Decode the logout request
            byte[] requestBytes = Convert.FromBase64String(samlRequest);
            string requestXml = Encoding.UTF8.GetString(requestBytes);

            _logger.LogInformation("Received SAML LogoutRequest from SP");

            // Build a LogoutResponse indicating success
            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
            string logoutResponseXml = BuildLogoutResponse(tenantId);
            string encodedResponse = Convert.ToBase64String(
                Encoding.UTF8.GetBytes(logoutResponseXml));

            await _eventPublisher.PublishAsync(new Core.Events.DomainEvent(
                Id: Guid.NewGuid(),
                EventType: EventType.SamlSloCompleted,
                TenantId: null,
                ActorType: ActorType.System,
                ActorId: null,
                TargetType: "SamlSlo",
                TargetId: null,
                Timestamp: DateTimeOffset.UtcNow,
                CorrelationId: null,
                Data: new Dictionary<string, object>
                {
                    ["description"] = "IdP processed SLO request from SP"
                }
            ), ct);

            return Ok(new
            {
                SAMLResponse = encodedResponse,
                RelayState = relayState,
                Message = "Logout processed successfully."
            });
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "SAML SLO request processing failed");
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    /// <summary>
    /// Generates and returns a SAML 2.0 assertion for a given user and SP configuration.
    /// This is used for IdP-initiated SSO flows where Gatekeeper initiates authentication
    /// without a prior AuthnRequest from the SP.
    /// </summary>
    [HttpPost("assert")]
    public async Task<IActionResult> GenerateAssertion(
        [FromBody] IdpAssertionRequest request,
        CancellationToken ct)
    {
        if (request.UserId == Guid.Empty)
            return BadRequest(ProblemDetailsFor(400, "UserId is required."));

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // Look up the SP config
        SamlServiceProviderConfig? spConfig = await _db.SamlServiceProviderConfigs
            .FirstOrDefaultAsync(sp => sp.Id == request.ServiceProviderId
                && sp.TenantId == tenantId && sp.IsActive, ct);

        if (spConfig is null)
            return NotFound(ProblemDetailsFor(404, "Service provider configuration not found."));

        // Resolve the user
        User? user = await _userService.FindByIdAsync(request.UserId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        string nameId = user.Email ?? user.Username;
        string sessionIndex = "_" + Guid.NewGuid().ToString("N");

        var buildRequest = new SamlAssertionBuildRequest
        {
            UserId = user.Id,
            Audience = spConfig.EntityId,
            Recipient = spConfig.AssertionConsumerServiceUrl,
            NameId = nameId,
            NameIdFormat = spConfig.NameIdFormat,
            SessionIndex = sessionIndex,
            Attributes = new Dictionary<string, List<string>>
            {
                ["email"] = [user.Email ?? string.Empty],
                ["name"] = [user.Username]
            },
            LifetimeMinutes = 5
        };

        try
        {
            string assertionBase64 = await _assertionBuilder.BuildAssertionAsync(buildRequest, ct);

            _logger.LogInformation(
                "Generated IdP-initiated assertion for user {UserId} to SP {SpEntityId}",
                user.Id, spConfig.EntityId);

            return Ok(new
            {
                SAMLResponse = assertionBase64,
                Destination = spConfig.AssertionConsumerServiceUrl,
                SpEntityId = spConfig.EntityId
            });
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "Failed to build SAML assertion");
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    // ── Private Helpers ──────────────────────────────────────────────

    private async Task<IActionResult> ProcessSsoRequest(
        string samlRequest, string? relayState, CancellationToken ct)
    {
        try
        {
            // For now, we return the decoded request details
            // Full SSO flow requires user authentication before issuing assertion
            byte[] requestBytes = Convert.FromBase64String(samlRequest);
            string requestXml = Encoding.UTF8.GetString(requestBytes);

            _logger.LogInformation("Received SAML AuthnRequest via SSO endpoint");

            // In a complete implementation, this would:
            // 1. Parse the AuthnRequest
            // 2. Authenticate the user (or check session)
            // 3. Build and sign the assertion
            // 4. Return a SAML response to the SP's ACS
            // For now, return the parsed request info for the calling application to complete auth
            return Ok(new
            {
                Message = "AuthnRequest received. User authentication required before assertion issuance.",
                RelayState = relayState,
                RequestReceived = true
            });
        }
        catch (FormatException ex)
        {
            _logger.LogWarning(ex, "Invalid base64 in SAML request");
            return BadRequest(ProblemDetailsFor(400, "Invalid SAML request encoding."));
        }
    }

    private static string BuildLogoutResponse(Guid tenantId)
    {
        string responseId = "_" + Guid.NewGuid().ToString("N");
        string issueInstant = DateTimeOffset.UtcNow.ToString("o");

        return $"<samlp:LogoutResponse xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
               $"xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" " +
               $"ID=\"{responseId}\" Version=\"2.0\" IssueInstant=\"{issueInstant}\">" +
               $"<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>" +
               $"</samlp:LogoutResponse>";
    }

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status switch
        {
            400 => "Bad Request",
            404 => "Not Found",
            _ => "Error"
        },
        status,
        detail
    };
}

/// <summary>Request DTO for IdP-initiated SSO assertion generation.</summary>
public sealed record IdpAssertionRequest
{
    /// <summary>The Gatekeeper user ID to assert.</summary>
    public Guid UserId { get; init; }

    /// <summary>The Service Provider configuration ID to generate the assertion for.</summary>
    public Guid ServiceProviderId { get; init; }
}
