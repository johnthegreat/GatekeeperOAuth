using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin CRUD endpoints for managing per-tenant themes, assets, presets, and import/export (Phase 9.11).
/// All operations are tenant-scoped.
/// </summary>
[ApiController]
[Route("api/v1/admin/themes")]
public sealed class AdminThemesController : ControllerBase
{
    private readonly IThemeService _themeService;

    public AdminThemesController(IThemeService themeService)
    {
        _themeService = themeService;
    }

    /// <summary>Lists all themes for the current tenant.</summary>
    [HttpGet]
    public async Task<IActionResult> ListThemes(CancellationToken ct)
    {
        var themes = await _themeService.ListThemesAsync(ct);
        return Ok(themes);
    }

    /// <summary>Creates a new theme.</summary>
    [HttpPost]
    public async Task<IActionResult> CreateTheme([FromBody] SaveThemeRequest request, CancellationToken ct)
    {
        var theme = await _themeService.CreateThemeAsync(request, ct);
        return CreatedAtAction(nameof(GetTheme), new { id = theme.Id }, theme);
    }

    /// <summary>Gets a theme by ID with full detail and assets.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetTheme(Guid id, CancellationToken ct)
    {
        var theme = await _themeService.GetThemeAsync(id, ct);
        if (theme is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Theme {id} not found." });
        return Ok(theme);
    }

    /// <summary>Updates an existing theme.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> UpdateTheme(Guid id, [FromBody] SaveThemeRequest request, CancellationToken ct)
    {
        var theme = await _themeService.UpdateThemeAsync(id, request, ct);
        if (theme is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Theme {id} not found." });
        return Ok(theme);
    }

    /// <summary>Deletes a theme by ID.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> DeleteTheme(Guid id, CancellationToken ct)
    {
        var deleted = await _themeService.DeleteThemeAsync(id, ct);
        if (!deleted)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Theme {id} not found." });
        return NoContent();
    }

    /// <summary>Activates a theme as the default for the tenant, deactivating others.</summary>
    [HttpPut("{id:guid}/activate")]
    public async Task<IActionResult> ActivateTheme(Guid id, CancellationToken ct)
    {
        var activated = await _themeService.ActivateThemeAsync(id, ct);
        if (!activated)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Theme {id} not found." });
        return Ok();
    }

    /// <summary>Uploads a binary asset to a theme.</summary>
    [HttpPost("{id:guid}/assets")]
    public async Task<IActionResult> UploadAsset(Guid id, [FromBody] UploadThemeAssetRequest request, CancellationToken ct)
    {
        var asset = await _themeService.UploadAssetAsync(id, request, ct);
        if (asset is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Theme {id} not found." });
        return CreatedAtAction(nameof(GetAsset), new { id, assetId = asset.Id }, asset);
    }

    /// <summary>Gets an asset including its Base64 data.</summary>
    [HttpGet("{id:guid}/assets/{assetId:guid}")]
    public async Task<IActionResult> GetAsset(Guid id, Guid assetId, CancellationToken ct)
    {
        var asset = await _themeService.GetAssetAsync(id, assetId, ct);
        if (asset is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Asset {assetId} not found in theme {id}." });
        return Ok(asset);
    }

    /// <summary>Deletes an asset from a theme.</summary>
    [HttpDelete("{id:guid}/assets/{assetId:guid}")]
    public async Task<IActionResult> DeleteAsset(Guid id, Guid assetId, CancellationToken ct)
    {
        var deleted = await _themeService.DeleteAssetAsync(id, assetId, ct);
        if (!deleted)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Asset {assetId} not found in theme {id}." });
        return NoContent();
    }

    /// <summary>Lists built-in theme presets.</summary>
    [HttpGet("presets")]
    public IActionResult GetPresets()
    {
        var presets = _themeService.GetPresets();
        return Ok(presets);
    }

    /// <summary>Applies a built-in preset, creating a new theme for the tenant.</summary>
    [HttpPost("presets/{name}/apply")]
    public async Task<IActionResult> ApplyPreset(string name, CancellationToken ct)
    {
        var theme = await _themeService.ApplyPresetAsync(name, ct);
        if (theme is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Preset '{name}' not found." });
        return CreatedAtAction(nameof(GetTheme), new { id = theme.Id }, theme);
    }

    /// <summary>Exports a theme with all assets as a portable envelope.</summary>
    [HttpGet("{id:guid}/export")]
    public async Task<IActionResult> ExportTheme(Guid id, CancellationToken ct)
    {
        var export = await _themeService.ExportThemeAsync(id, ct);
        if (export is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Theme {id} not found." });
        return Ok(export);
    }

    /// <summary>Imports a theme from an export envelope.</summary>
    [HttpPost("import")]
    public async Task<IActionResult> ImportTheme([FromBody] ThemeExportDto export, CancellationToken ct)
    {
        var theme = await _themeService.ImportThemeAsync(export, ct);
        return CreatedAtAction(nameof(GetTheme), new { id = theme.Id }, theme);
    }
}
