using System.Text;
using System.Xml.Linq;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Implements the CAS (Central Authentication Service) protocol v2/v3 endpoints
/// including login, service ticket validation, proxy tickets, and single logout.
/// </summary>
[FeatureGate(FeatureGateKeys.Cas)]
[ApiController]
public sealed class CasController : ControllerBase
{
    private static readonly XNamespace CasNs = "http://www.yale.edu/tp/cas";

    private readonly ICasService _casService;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<CasController> _logger;

    public CasController(ICasService casService, ITenantProvider tenantProvider, ILogger<CasController> logger)
    {
        _casService = casService;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <summary>
    /// CAS login endpoint. Redirects to the service with a service ticket if the user is authenticated.
    /// </summary>
    [HttpGet("cas/login")]
    public async Task<IActionResult> Login([FromQuery] string? service, [FromQuery] bool? renew, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(service))
        {
            return BadRequest(new { error = "Missing 'service' parameter" });
        }

        // Check if user is already authenticated (session-based)
        string? userIdStr = HttpContext.Request.Headers["X-User-Id"];
        if (string.IsNullOrEmpty(userIdStr) || !Guid.TryParse(userIdStr, out Guid userId))
        {
            // Not authenticated — redirect to login page with CAS return URL
            string loginUrl = $"/api/v1/auth/login?returnUrl={Uri.EscapeDataString($"/cas/login?service={Uri.EscapeDataString(service)}")}";
            return Redirect(loginUrl);
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        string ticket = await _casService.IssueServiceTicketAsync(tenantId, userId, service, ct);

        // Redirect to service with ticket
        string separator = service.Contains('?') ? "&" : "?";
        return Redirect($"{service}{separator}ticket={Uri.EscapeDataString(ticket)}");
    }

    /// <summary>
    /// CAS v2 service ticket validation endpoint.
    /// Returns XML with the authenticated principal or an error.
    /// </summary>
    [HttpGet("cas/serviceValidate")]
    public async Task<IActionResult> ServiceValidate([FromQuery] string? ticket, [FromQuery] string? service, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(ticket) || string.IsNullOrEmpty(service))
        {
            return CasXmlResponse(BuildFailureResponse("INVALID_REQUEST", "Missing 'ticket' or 'service' parameter"));
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        CasValidationResult result = await _casService.ValidateTicketAsync(tenantId, ticket, service, ct);

        if (!result.Success)
        {
            return CasXmlResponse(BuildFailureResponse(result.Error ?? "INTERNAL_ERROR", "Ticket validation failed"));
        }

        return CasXmlResponse(BuildSuccessResponse(result.Principal!, null));
    }

    /// <summary>
    /// CAS v3 service ticket validation endpoint with attribute release.
    /// </summary>
    [HttpGet("cas/p3/serviceValidate")]
    public async Task<IActionResult> ServiceValidateV3([FromQuery] string? ticket, [FromQuery] string? service, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(ticket) || string.IsNullOrEmpty(service))
        {
            return CasXmlResponse(BuildFailureResponse("INVALID_REQUEST", "Missing 'ticket' or 'service' parameter"));
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        CasValidationResult result = await _casService.ValidateTicketV3Async(tenantId, ticket, service, ct);

        if (!result.Success)
        {
            return CasXmlResponse(BuildFailureResponse(result.Error ?? "INTERNAL_ERROR", "Ticket validation failed"));
        }

        return CasXmlResponse(BuildSuccessResponse(result.Principal!, result.Attributes));
    }

    /// <summary>
    /// CAS proxy ticket endpoint.
    /// </summary>
    [HttpGet("cas/proxy")]
    public async Task<IActionResult> Proxy([FromQuery] string? pgt, [FromQuery] string? targetService, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(pgt) || string.IsNullOrEmpty(targetService))
        {
            return CasXmlResponse(BuildFailureResponse("INVALID_REQUEST", "Missing 'pgt' or 'targetService' parameter"));
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        string? proxyTicket = await _casService.IssueProxyTicketAsync(tenantId, pgt, targetService, ct);

        if (proxyTicket is null)
        {
            return CasXmlResponse(BuildFailureResponse("BAD_PGT", "Invalid proxy-granting ticket"));
        }

        var doc = new XDocument(
            new XElement(CasNs + "serviceResponse",
                new XElement(CasNs + "proxySuccess",
                    new XElement(CasNs + "proxyTicket", proxyTicket))));

        return CasXmlResponse(doc);
    }

    /// <summary>
    /// CAS single logout endpoint.
    /// </summary>
    [HttpGet("cas/logout")]
    public async Task<IActionResult> Logout([FromQuery] string? service, CancellationToken ct)
    {
        string? userIdStr = HttpContext.Request.Headers["X-User-Id"];
        if (!string.IsNullOrEmpty(userIdStr) && Guid.TryParse(userIdStr, out Guid userId))
        {
            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
            await _casService.LogoutAsync(tenantId, userId, ct);
        }

        if (!string.IsNullOrEmpty(service))
        {
            return Redirect(service);
        }

        return Ok(new { message = "Logged out" });
    }

    private static XDocument BuildSuccessResponse(string principal, IDictionary<string, string>? attributes)
    {
        var authSuccess = new XElement(CasNs + "authenticationSuccess",
            new XElement(CasNs + "user", principal));

        if (attributes is { Count: > 0 })
        {
            var attrsElement = new XElement(CasNs + "attributes");
            foreach ((string key, string value) in attributes)
            {
                attrsElement.Add(new XElement(CasNs + key, value));
            }
            authSuccess.Add(attrsElement);
        }

        return new XDocument(new XElement(CasNs + "serviceResponse", authSuccess));
    }

    private static XDocument BuildFailureResponse(string code, string message)
    {
        return new XDocument(
            new XElement(CasNs + "serviceResponse",
                new XElement(CasNs + "authenticationFailure",
                    new XAttribute("code", code),
                    message)));
    }

    private ContentResult CasXmlResponse(XDocument doc)
    {
        return Content(doc.ToString(), "application/xml", Encoding.UTF8);
    }
}
