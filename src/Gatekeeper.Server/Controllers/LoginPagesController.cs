using Gatekeeper.Core.Interfaces;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Public endpoint for rendering login pages by type using the active template and theme.
/// No authentication required — exempt from AdminApiKeyMiddleware.
/// </summary>
[ApiController]
[Route("api/v1/pages")]
public sealed class LoginPagesController : ControllerBase
{
    private readonly ILoginPageService _loginPageService;

    public LoginPagesController(ILoginPageService loginPageService)
    {
        _loginPageService = loginPageService;
    }

    /// <summary>Renders a page by type (e.g. Login, Consent, Error) using the active template and theme.</summary>
    [HttpGet("{type}")]
    public async Task<IActionResult> RenderPage(string type, CancellationToken ct)
    {
        string? html = await _loginPageService.RenderPageAsync(type, null, ct);
        if (html is null)
            return NotFound();

        return Content(html, "text/html");
    }
}
