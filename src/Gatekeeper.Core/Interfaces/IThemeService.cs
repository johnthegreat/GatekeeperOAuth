using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages per-tenant themes: colors, typography, logos, CSS overrides, assets, presets, and import/export.
/// </summary>
public interface IThemeService
{
    /// <summary>Lists all themes for the current tenant.</summary>
    Task<IReadOnlyList<ThemeDto>> ListThemesAsync(CancellationToken ct = default);

    /// <summary>Gets a theme by ID.</summary>
    Task<ThemeDetailDto?> GetThemeAsync(Guid themeId, CancellationToken ct = default);

    /// <summary>Creates a new theme.</summary>
    Task<ThemeDetailDto> CreateThemeAsync(SaveThemeRequest request, CancellationToken ct = default);

    /// <summary>Updates an existing theme.</summary>
    Task<ThemeDetailDto?> UpdateThemeAsync(Guid themeId, SaveThemeRequest request, CancellationToken ct = default);

    /// <summary>Deletes a theme.</summary>
    Task<bool> DeleteThemeAsync(Guid themeId, CancellationToken ct = default);

    /// <summary>Gets the active default theme for the current tenant.</summary>
    Task<ThemeDetailDto?> GetActiveThemeAsync(CancellationToken ct = default);

    /// <summary>Sets a theme as the default for its tenant, deactivating the previous default.</summary>
    Task<bool> ActivateThemeAsync(Guid themeId, CancellationToken ct = default);

    /// <summary>Generates CSS custom-property declarations from theme colors and fonts.</summary>
    Task<string?> GenerateThemeCssAsync(CancellationToken ct = default);

    // ── Assets ───────────────────────────────────────────────────

    /// <summary>Uploads an asset to a theme.</summary>
    Task<ThemeAssetDto?> UploadAssetAsync(Guid themeId, UploadThemeAssetRequest request, CancellationToken ct = default);

    /// <summary>Gets an asset including its binary data.</summary>
    Task<ThemeAssetDataDto?> GetAssetAsync(Guid themeId, Guid assetId, CancellationToken ct = default);

    /// <summary>Deletes an asset from a theme.</summary>
    Task<bool> DeleteAssetAsync(Guid themeId, Guid assetId, CancellationToken ct = default);

    // ── Presets ──────────────────────────────────────────────────

    /// <summary>Lists built-in theme presets.</summary>
    IReadOnlyList<ThemePresetDto> GetPresets();

    /// <summary>Applies a built-in preset to the current tenant, creating a new theme.</summary>
    Task<ThemeDetailDto?> ApplyPresetAsync(string presetName, CancellationToken ct = default);

    // ── Import / Export ──────────────────────────────────────────

    /// <summary>Exports a theme with all its assets.</summary>
    Task<ThemeExportDto?> ExportThemeAsync(Guid themeId, CancellationToken ct = default);

    /// <summary>Imports a theme from an export envelope, creating a new theme in the current tenant.</summary>
    Task<ThemeDetailDto> ImportThemeAsync(ThemeExportDto export, CancellationToken ct = default);
}
