using Gatekeeper.Core.Interfaces;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Public endpoints for retrieving the active theme and generated CSS (Phase 9.11).
/// These routes are exempt from AdminApiKeyMiddleware authentication.
/// </summary>
[ApiController]
[Route("api/v1/themes")]
public sealed class ThemesController : ControllerBase
{
    private readonly IThemeService _themeService;

    public ThemesController(IThemeService themeService)
    {
        _themeService = themeService;
    }

    /// <summary>Gets the active default theme for the current tenant.</summary>
    [HttpGet("active")]
    public async Task<IActionResult> GetActiveTheme(CancellationToken ct)
    {
        var theme = await _themeService.GetActiveThemeAsync(ct);
        if (theme is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = "No active theme found for this tenant." });
        return Ok(theme);
    }

    /// <summary>Returns the generated CSS custom properties for the active theme.</summary>
    [HttpGet("active/css")]
    public async Task<IActionResult> GetActiveCss(CancellationToken ct)
    {
        var css = await _themeService.GenerateThemeCssAsync(ct);
        if (css is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = "No active theme found for this tenant." });
        return Content(css, "text/css");
    }
}
