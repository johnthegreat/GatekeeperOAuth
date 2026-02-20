using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Server.Attributes;
using Gatekeeper.Server.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// WS-Federation Passive Requestor Profile endpoints.
/// Handles sign-in (wa=wsignin1.0), sign-out (wa=wsignout1.0), and metadata.
/// </summary>
[FeatureGate(FeatureGateKeys.WsFederation)]
[ApiController]
public sealed class WsFederationController : ControllerBase
{
    private readonly IWsFederationService _wsFedService;
    private readonly ITenantProvider _tenantProvider;
    private readonly IOptions<ServerOptions> _options;
    private readonly ILogger<WsFederationController> _logger;

    public WsFederationController(
        IWsFederationService wsFedService,
        ITenantProvider tenantProvider,
        IOptions<ServerOptions> options,
        ILogger<WsFederationController> logger)
    {
        _wsFedService = wsFedService;
        _tenantProvider = tenantProvider;
        _options = options;
        _logger = logger;
    }

    /// <summary>
    /// WS-Federation GET endpoint. Processes sign-in and sign-out requests based on the 'wa' parameter.
    /// </summary>
    [HttpGet("wsfed")]
    public async Task<IActionResult> Get(
        [FromQuery] string? wa,
        [FromQuery] string? wtrealm,
        [FromQuery] string? wreply,
        [FromQuery] string? wctx,
        CancellationToken ct)
    {
        if (string.Equals(wa, "wsignin1.0", StringComparison.OrdinalIgnoreCase))
        {
            return await HandleSignIn(wtrealm, wreply, wctx, ct);
        }

        if (string.Equals(wa, "wsignout1.0", StringComparison.OrdinalIgnoreCase))
        {
            return await HandleSignOut(wreply, ct);
        }

        return BadRequest(new { error = "unsupported_action", error_description = $"Unknown wa parameter: {wa}" });
    }

    /// <summary>
    /// WS-Federation POST endpoint for token response.
    /// </summary>
    [HttpPost("wsfed")]
    public async Task<IActionResult> Post(
        [FromForm] string? wa,
        [FromForm] string? wtrealm,
        [FromForm] string? wreply,
        [FromForm] string? wctx,
        CancellationToken ct)
    {
        if (string.Equals(wa, "wsignin1.0", StringComparison.OrdinalIgnoreCase))
        {
            return await HandleSignIn(wtrealm, wreply, wctx, ct);
        }

        return BadRequest(new { error = "unsupported_action" });
    }

    /// <summary>
    /// WS-Federation metadata endpoint (FederationMetadata.xml).
    /// </summary>
    [HttpGet("wsfed/metadata")]
    public async Task<IActionResult> Metadata(CancellationToken ct)
    {
        string issuer = _options.Value.Issuer;
        string metadata = await _wsFedService.GenerateMetadataAsync(issuer, ct);
        return Content(metadata, "application/xml", Encoding.UTF8);
    }

    private async Task<IActionResult> HandleSignIn(string? wtrealm, string? wreply, string? wctx, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(wtrealm))
        {
            return BadRequest(new { error = "missing_wtrealm", error_description = "The wtrealm parameter is required" });
        }

        wreply ??= wtrealm; // Default wreply to wtrealm if not specified

        // Check authentication
        string? userIdStr = HttpContext.Request.Headers["X-User-Id"];
        if (string.IsNullOrEmpty(userIdStr) || !Guid.TryParse(userIdStr, out Guid userId))
        {
            string loginUrl = $"/api/v1/auth/login?returnUrl={Uri.EscapeDataString($"/wsfed?wa=wsignin1.0&wtrealm={Uri.EscapeDataString(wtrealm)}&wreply={Uri.EscapeDataString(wreply)}")}";
            return Redirect(loginUrl);
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        WsFederationSignInResult result = await _wsFedService.ProcessSignInAsync(tenantId, userId, wtrealm, wreply, wctx, ct);

        if (!result.Success)
        {
            return BadRequest(new { error = "sign_in_failed", error_description = result.Error });
        }

        // Return auto-POST form to the wreply URL
        string html = BuildAutoPostForm(result.Wreply!, result.WResult!, result.Wctx);
        return Content(html, "text/html", Encoding.UTF8);
    }

    private async Task<IActionResult> HandleSignOut(string? wreply, CancellationToken ct)
    {
        string? userIdStr = HttpContext.Request.Headers["X-User-Id"];
        if (!string.IsNullOrEmpty(userIdStr) && Guid.TryParse(userIdStr, out Guid userId))
        {
            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
            await _wsFedService.ProcessSignOutAsync(tenantId, userId, wreply, ct);
        }

        if (!string.IsNullOrEmpty(wreply))
        {
            return Redirect(wreply);
        }

        return Ok(new { message = "Signed out" });
    }

    private static string BuildAutoPostForm(string wreply, string wresult, string? wctx)
    {
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html><head><title>Working...</title></head><body>");
        sb.Append("<form method=\"POST\" action=\"").Append(System.Net.WebUtility.HtmlEncode(wreply)).Append("\">");
        sb.Append("<input type=\"hidden\" name=\"wa\" value=\"wsignin1.0\" />");
        sb.Append("<input type=\"hidden\" name=\"wresult\" value=\"").Append(System.Net.WebUtility.HtmlEncode(wresult)).Append("\" />");
        if (!string.IsNullOrEmpty(wctx))
        {
            sb.Append("<input type=\"hidden\" name=\"wctx\" value=\"").Append(System.Net.WebUtility.HtmlEncode(wctx)).Append("\" />");
        }
        sb.Append("<noscript><button type=\"submit\">Continue</button></noscript>");
        sb.Append("</form>");
        sb.Append("<script>document.forms[0].submit();</script>");
        sb.Append("</body></html>");
        return sb.ToString();
    }
}
