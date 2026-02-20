using System.Web;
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
/// SAML 2.0 Service Provider endpoints: Assertion Consumer Service (ACS),
/// SP metadata, login initiation, and Single Logout.
/// </summary>
[FeatureGate(FeatureGateKeys.Saml)]
[ApiController]
[Route("saml")]
public sealed class SamlController : ControllerBase
{
    private readonly ISamlService _samlService;
    private readonly ISamlMetadataService _metadataService;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<SamlController> _logger;

    public SamlController(
        ISamlService samlService,
        ISamlMetadataService metadataService,
        ITenantProvider tenantProvider,
        ILogger<SamlController> logger)
    {
        _samlService = samlService;
        _metadataService = metadataService;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <summary>
    /// SAML 2.0 Assertion Consumer Service endpoint.
    /// Receives and processes SAML responses from external Identity Providers via HTTP-POST binding.
    /// </summary>
    [HttpPost("acs")]
    [Consumes("application/x-www-form-urlencoded")]
    public async Task<IActionResult> AssertionConsumerService(
        [FromForm(Name = "SAMLResponse")] string samlResponse,
        [FromForm(Name = "RelayState")] string? relayState,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(samlResponse))
            return BadRequest(ProblemDetailsFor(400, "SAMLResponse parameter is required."));

        try
        {
            SamlAssertionDto assertion = await _samlService.ProcessResponseAsync(
                samlResponse, relayState, ct);

            return Ok(new
            {
                assertion.Subject,
                assertion.NameId,
                assertion.NameIdFormat,
                assertion.Issuer,
                assertion.SessionIndex,
                assertion.Attributes,
                RelayState = relayState
            });
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "SAML response processing failed");
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    /// <summary>
    /// Returns the SAML 2.0 SP metadata XML document for this Gatekeeper instance.
    /// External IdPs use this metadata to configure Gatekeeper as a trusted Service Provider.
    /// </summary>
    [HttpGet("metadata")]
    [Produces("application/xml")]
    public async Task<IActionResult> GetSpMetadata(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        try
        {
            string metadataXml = await _metadataService.GenerateSpMetadataAsync(tenantId, ct);
            return Content(metadataXml, "application/xml");
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "Failed to generate SP metadata");
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    /// <summary>
    /// Initiates a SAML 2.0 SP-initiated SSO flow by generating an AuthnRequest
    /// and redirecting the user to the specified Identity Provider.
    /// </summary>
    [HttpGet("login/{providerId:guid}")]
    public async Task<IActionResult> InitiateLogin(
        Guid providerId,
        [FromQuery] string? relayState,
        CancellationToken ct)
    {
        try
        {
            string encodedRequest = await _samlService.GenerateAuthnRequestAsync(
                providerId, relayState, ct);

            // For the response, we return the encoded AuthnRequest and target URL
            // so the client can perform the redirect or form POST
            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            var config = await GetSamlIdpConfigAsync(providerId, tenantId, ct);
            if (config is null)
                return NotFound(ProblemDetailsFor(404, "SAML identity provider not found."));

            return Ok(new
            {
                SamlRequest = encodedRequest,
                Destination = config.SingleSignOnServiceUrl,
                Binding = config.SamlBinding.ToString(),
                RelayState = relayState
            });
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "Failed to initiate SAML login for provider {ProviderId}", providerId);
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    /// <summary>
    /// Initiates SP-initiated Single Logout by generating a LogoutRequest
    /// directed at the specified Identity Provider.
    /// </summary>
    [HttpPost("slo")]
    public async Task<IActionResult> InitiateSingleLogout(
        [FromBody] SamlLogoutRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.NameId))
            return BadRequest(ProblemDetailsFor(400, "NameId is required."));

        try
        {
            string encodedRequest = await _samlService.GenerateLogoutRequestAsync(
                request.ProviderId, request.NameId, request.SessionIndex, ct);

            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            var config = await GetSamlIdpConfigAsync(request.ProviderId, tenantId, ct);
            if (config is null)
                return NotFound(ProblemDetailsFor(404, "SAML identity provider not found."));

            return Ok(new
            {
                SamlRequest = encodedRequest,
                Destination = config.SingleLogoutServiceUrl,
                Binding = config.SamlBinding.ToString()
            });
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "Failed to initiate SAML logout");
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    /// <summary>
    /// Receives a SAML 2.0 LogoutResponse from an IdP after SP-initiated Single Logout.
    /// </summary>
    [HttpPost("slo/response")]
    [Consumes("application/x-www-form-urlencoded")]
    public async Task<IActionResult> ProcessLogoutResponse(
        [FromForm(Name = "SAMLResponse")] string samlResponse,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(samlResponse))
            return BadRequest(ProblemDetailsFor(400, "SAMLResponse parameter is required."));

        try
        {
            await _samlService.ProcessLogoutResponseAsync(samlResponse, ct);
            return Ok(new { message = "Logout completed successfully." });
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "SAML LogoutResponse processing failed");
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────

    private async Task<SamlIdentityProviderConfig?> GetSamlIdpConfigAsync(
        Guid providerId, Guid tenantId, CancellationToken ct)
    {
        return await HttpContext.RequestServices
            .GetRequiredService<GatekeeperDbContext>()
            .SamlIdentityProviderConfigs
            .FirstOrDefaultAsync(c => c.IdentityProviderId == providerId
                && c.TenantId == tenantId && c.IsActive, ct);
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

/// <summary>Request DTO for initiating SP-initiated Single Logout.</summary>
public sealed record SamlLogoutRequest
{
    /// <summary>The SAML Identity Provider ID to send the logout request to.</summary>
    public Guid ProviderId { get; init; }

    /// <summary>The NameID of the user whose session should be terminated.</summary>
    public string NameId { get; init; } = string.Empty;

    /// <summary>The session index from the original SAML assertion, if available.</summary>
    public string? SessionIndex { get; init; }
}
