using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// WS-Trust Security Token Service (STS) endpoint.
/// Processes SOAP-based RST/RSTR messages for token Issue, Validate, Cancel, and Renew.
/// </summary>
[FeatureGate(FeatureGateKeys.WsTrust)]
[ApiController]
[Route("ws-trust")]
public sealed class WsTrustController : ControllerBase
{
    private readonly IWsTrustService _wsTrustService;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<WsTrustController> _logger;

    public WsTrustController(
        IWsTrustService wsTrustService,
        ITenantProvider tenantProvider,
        ILogger<WsTrustController> logger)
    {
        _wsTrustService = wsTrustService;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <summary>
    /// Main WS-Trust STS endpoint. Accepts SOAP envelopes containing RST messages
    /// and returns RSTR responses.
    /// </summary>
    [HttpPost("sts")]
    [Consumes("application/soap+xml", "text/xml")]
    public async Task<IActionResult> ProcessRequest(CancellationToken ct)
    {
        using var reader = new StreamReader(Request.Body, Encoding.UTF8);
        string soapEnvelope = await reader.ReadToEndAsync(ct);

        if (string.IsNullOrWhiteSpace(soapEnvelope))
        {
            return BadRequest(BuildSoapFault("Invalid request", "Empty SOAP envelope"));
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        WsTrustResponse result = await _wsTrustService.ProcessRequestAsync(tenantId, soapEnvelope, ct);

        if (!result.Success)
        {
            return Content(BuildSoapFault("RequestFailed", result.Error ?? "Unknown error"),
                "application/soap+xml", Encoding.UTF8);
        }

        string soapResponse = WrapInSoapEnvelope(result.ResponseXml!);
        return Content(soapResponse, "application/soap+xml", Encoding.UTF8);
    }

    /// <summary>
    /// Direct token issuance endpoint (non-SOAP, JSON-friendly).
    /// Useful for clients that don't want to construct SOAP envelopes.
    /// </summary>
    [HttpPost("issue")]
    public async Task<IActionResult> IssueToken([FromBody] WsTrustIssueRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        string? userIdStr = HttpContext.Request.Headers["X-User-Id"];
        Guid userId = Guid.TryParse(userIdStr, out Guid uid) ? uid : Guid.Empty;

        WsTrustRequest rstRequest = new(
            "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue",
            request.AppliesTo,
            request.TokenType,
            request.KeyType,
            null, null);

        WsTrustResponse result = await _wsTrustService.IssueTokenAsync(tenantId, userId, rstRequest, ct);

        if (!result.Success)
        {
            return BadRequest(new { error = "issue_failed", error_description = result.Error });
        }

        return Ok(new
        {
            token_type = result.TokenType,
            token = result.TokenXml,
            created = result.Created,
            expires = result.Expires
        });
    }

    /// <summary>
    /// Direct token validation endpoint (non-SOAP).
    /// </summary>
    [HttpPost("validate")]
    public async Task<IActionResult> ValidateToken([FromBody] WsTrustValidateRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        WsTrustResponse result = await _wsTrustService.ValidateTokenAsync(
            tenantId, request.Token, request.TokenType ?? "urn:oasis:names:tc:SAML:2.0:assertion", ct);

        return Ok(new
        {
            valid = result.Success,
            error = result.Error
        });
    }

    private static string WrapInSoapEnvelope(string body)
    {
        var sb = new StringBuilder();
        sb.Append("<?xml version=\"1.0\" encoding=\"utf-8\"?>");
        sb.Append("<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">");
        sb.Append("<s:Body>");
        sb.Append(body);
        sb.Append("</s:Body>");
        sb.Append("</s:Envelope>");
        return sb.ToString();
    }

    private static string BuildSoapFault(string code, string reason)
    {
        var sb = new StringBuilder();
        sb.Append("<?xml version=\"1.0\" encoding=\"utf-8\"?>");
        sb.Append("<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">");
        sb.Append("<s:Body>");
        sb.Append("<s:Fault>");
        sb.Append("<s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>").Append(System.Net.WebUtility.HtmlEncode(code)).Append("</s:Value></s:Subcode></s:Code>");
        sb.Append("<s:Reason><s:Text xml:lang=\"en\">").Append(System.Net.WebUtility.HtmlEncode(reason)).Append("</s:Text></s:Reason>");
        sb.Append("</s:Fault>");
        sb.Append("</s:Body>");
        sb.Append("</s:Envelope>");
        return sb.ToString();
    }
}

/// <summary>Request model for the non-SOAP token issuance endpoint.</summary>
public sealed record WsTrustIssueRequest(string? AppliesTo, string? TokenType, string? KeyType);

/// <summary>Request model for the non-SOAP token validation endpoint.</summary>
public sealed record WsTrustValidateRequest(string Token, string? TokenType);
