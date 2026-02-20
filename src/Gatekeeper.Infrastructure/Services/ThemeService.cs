using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages per-tenant themes: colors, typography, logos, CSS overrides, assets, presets, and import/export.
/// </summary>
public sealed class ThemeService : IThemeService
{
    private readonly GatekeeperDbContext _db;
    private readonly ITenantProvider _tenantProvider;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<ThemeService> _logger;

    private static readonly IReadOnlyList<ThemePresetDto> Presets =
    [
        new ThemePresetDto("Default Light", "Clean light theme with blue accents", "#007bff"),
        new ThemePresetDto("Dark Mode", "Dark background with light text", "#0d6efd"),
        new ThemePresetDto("Corporate Blue", "Professional corporate blue palette", "#003366"),
        new ThemePresetDto("High Contrast (WCAG AAA)", "Maximum contrast for accessibility compliance", "#000000")
    ];

    private static readonly Dictionary<string, (string Primary, string Secondary, string Accent, string Background, string Text, string Error, string Font)> PresetValues =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["Default Light"] = ("#007bff", "#6c757d", "#007bff", "#ffffff", "#212529", "#dc3545", "Inter, sans-serif"),
            ["Dark Mode"] = ("#0d6efd", "#adb5bd", "#0d6efd", "#212529", "#f8f9fa", "#dc3545", "Inter, sans-serif"),
            ["Corporate Blue"] = ("#003366", "#336699", "#003366", "#f5f5f5", "#333333", "#cc0000", "Roboto, sans-serif"),
            ["High Contrast (WCAG AAA)"] = ("#000000", "#000000", "#000000", "#ffffff", "#000000", "#ff0000", "Arial, sans-serif")
        };

    public ThemeService(
        GatekeeperDbContext db,
        ITenantProvider tenantProvider,
        IEventPublisher eventPublisher,
        ILogger<ThemeService> logger)
    {
        _db = db;
        _tenantProvider = tenantProvider;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc/>
    public async Task<IReadOnlyList<ThemeDto>> ListThemesAsync(CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var themes = await _db.Themes
            .Where(t => t.TenantId == tenantId)
            .OrderBy(t => t.Name)
            .ToListAsync(ct);

        return themes.Select(t => new ThemeDto(
            t.Id, t.Name, t.IsActive, t.IsDefault, t.PrimaryColor, t.CreatedAt
        )).ToList();
    }

    /// <inheritdoc/>
    public async Task<ThemeDetailDto?> GetThemeAsync(Guid themeId, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var theme = await _db.Themes
            .Include(t => t.Assets)
            .FirstOrDefaultAsync(t => t.Id == themeId && t.TenantId == tenantId, ct);

        return theme is null ? null : MapToDetailDto(theme);
    }

    /// <inheritdoc/>
    public async Task<ThemeDetailDto> CreateThemeAsync(SaveThemeRequest request, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var theme = new Theme
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = request.Name,
            IsActive = request.IsActive,
            IsDefault = false,
            PrimaryColor = request.PrimaryColor,
            SecondaryColor = request.SecondaryColor,
            AccentColor = request.AccentColor,
            BackgroundColor = request.BackgroundColor,
            TextColor = request.TextColor,
            ErrorColor = request.ErrorColor,
            FontFamily = request.FontFamily,
            LogoUrl = request.LogoUrl,
            FaviconUrl = request.FaviconUrl,
            CustomCss = request.CustomCss,
            SettingsJson = request.SettingsJson ?? "{}",
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.Themes.Add(theme);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created theme {ThemeId} for tenant {TenantId}", theme.Id, tenantId);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.AdminActionPerformed,
            tenantId,
            ActorType.Admin,
            null,
            "Theme",
            theme.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object> { ["action"] = "theme_created", ["name"] = theme.Name }
        ), ct);

        return MapToDetailDto(theme);
    }

    /// <inheritdoc/>
    public async Task<ThemeDetailDto?> UpdateThemeAsync(Guid themeId, SaveThemeRequest request, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var theme = await _db.Themes
            .Include(t => t.Assets)
            .FirstOrDefaultAsync(t => t.Id == themeId && t.TenantId == tenantId, ct);

        if (theme is null) return null;

        theme.Name = request.Name;
        theme.IsActive = request.IsActive;
        theme.PrimaryColor = request.PrimaryColor;
        theme.SecondaryColor = request.SecondaryColor;
        theme.AccentColor = request.AccentColor;
        theme.BackgroundColor = request.BackgroundColor;
        theme.TextColor = request.TextColor;
        theme.ErrorColor = request.ErrorColor;
        theme.FontFamily = request.FontFamily;
        theme.LogoUrl = request.LogoUrl;
        theme.FaviconUrl = request.FaviconUrl;
        theme.CustomCss = request.CustomCss;
        theme.SettingsJson = request.SettingsJson ?? theme.SettingsJson;
        theme.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated theme {ThemeId} for tenant {TenantId}", themeId, tenantId);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.AdminActionPerformed,
            tenantId,
            ActorType.Admin,
            null,
            "Theme",
            themeId.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object> { ["action"] = "theme_updated", ["name"] = theme.Name }
        ), ct);

        return MapToDetailDto(theme);
    }

    /// <inheritdoc/>
    public async Task<bool> DeleteThemeAsync(Guid themeId, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var theme = await _db.Themes
            .FirstOrDefaultAsync(t => t.Id == themeId && t.TenantId == tenantId, ct);

        if (theme is null) return false;

        _db.Themes.Remove(theme);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted theme {ThemeId} for tenant {TenantId}", themeId, tenantId);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.AdminActionPerformed,
            tenantId,
            ActorType.Admin,
            null,
            "Theme",
            themeId.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object> { ["action"] = "theme_deleted" }
        ), ct);

        return true;
    }

    /// <inheritdoc/>
    public async Task<ThemeDetailDto?> GetActiveThemeAsync(CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var theme = await _db.Themes
            .Include(t => t.Assets)
            .FirstOrDefaultAsync(t => t.TenantId == tenantId && t.IsDefault && t.IsActive, ct);

        return theme is null ? null : MapToDetailDto(theme);
    }

    /// <inheritdoc/>
    public async Task<bool> ActivateThemeAsync(Guid themeId, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var theme = await _db.Themes
            .FirstOrDefaultAsync(t => t.Id == themeId && t.TenantId == tenantId, ct);

        if (theme is null) return false;

        // Deactivate all themes for the tenant first.
        var tenantThemes = await _db.Themes
            .Where(t => t.TenantId == tenantId)
            .ToListAsync(ct);

        foreach (var t in tenantThemes)
        {
            t.IsDefault = false;
        }

        // Activate the target theme.
        theme.IsDefault = true;
        theme.IsActive = true;
        theme.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Activated theme {ThemeId} for tenant {TenantId}", themeId, tenantId);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.AdminActionPerformed,
            tenantId,
            ActorType.Admin,
            null,
            "Theme",
            themeId.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object> { ["action"] = "theme_activated", ["name"] = theme.Name }
        ), ct);

        return true;
    }

    /// <inheritdoc/>
    public async Task<string?> GenerateThemeCssAsync(CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var theme = await _db.Themes
            .FirstOrDefaultAsync(t => t.TenantId == tenantId && t.IsDefault && t.IsActive, ct);

        if (theme is null) return null;

        var sb = new StringBuilder();
        sb.AppendLine(":root {");

        if (!string.IsNullOrEmpty(theme.PrimaryColor))
            sb.AppendLine($"  --gk-primary-color: {theme.PrimaryColor};");
        if (!string.IsNullOrEmpty(theme.SecondaryColor))
            sb.AppendLine($"  --gk-secondary-color: {theme.SecondaryColor};");
        if (!string.IsNullOrEmpty(theme.AccentColor))
            sb.AppendLine($"  --gk-accent-color: {theme.AccentColor};");
        if (!string.IsNullOrEmpty(theme.BackgroundColor))
            sb.AppendLine($"  --gk-background-color: {theme.BackgroundColor};");
        if (!string.IsNullOrEmpty(theme.TextColor))
            sb.AppendLine($"  --gk-text-color: {theme.TextColor};");
        if (!string.IsNullOrEmpty(theme.ErrorColor))
            sb.AppendLine($"  --gk-error-color: {theme.ErrorColor};");
        if (!string.IsNullOrEmpty(theme.FontFamily))
            sb.AppendLine($"  --gk-font-family: {theme.FontFamily};");

        sb.AppendLine("}");

        if (!string.IsNullOrWhiteSpace(theme.CustomCss))
        {
            sb.AppendLine();
            sb.Append(theme.CustomCss);
        }

        return sb.ToString();
    }

    // ── Assets ───────────────────────────────────────────────────

    /// <inheritdoc/>
    public async Task<ThemeAssetDto?> UploadAssetAsync(Guid themeId, UploadThemeAssetRequest request, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var theme = await _db.Themes
            .FirstOrDefaultAsync(t => t.Id == themeId && t.TenantId == tenantId, ct);

        if (theme is null) return null;

        if (!Enum.TryParse<ThemeAssetType>(request.AssetType, ignoreCase: true, out var assetType))
            assetType = ThemeAssetType.Logo;

        var asset = new ThemeAsset
        {
            Id = Guid.NewGuid(),
            ThemeId = themeId,
            AssetType = assetType,
            FileName = request.FileName,
            ContentType = request.ContentType,
            DataBase64 = request.DataBase64,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.ThemeAssets.Add(asset);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Uploaded asset {AssetId} to theme {ThemeId}", asset.Id, themeId);

        return MapToAssetDto(asset);
    }

    /// <inheritdoc/>
    public async Task<ThemeAssetDataDto?> GetAssetAsync(Guid themeId, Guid assetId, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var asset = await _db.ThemeAssets
            .Include(a => a.Theme)
            .FirstOrDefaultAsync(a => a.Id == assetId && a.ThemeId == themeId && a.Theme.TenantId == tenantId, ct);

        if (asset is null) return null;

        return new ThemeAssetDataDto(
            asset.Id,
            asset.AssetType.ToString(),
            asset.FileName,
            asset.ContentType,
            asset.DataBase64,
            asset.CreatedAt
        );
    }

    /// <inheritdoc/>
    public async Task<bool> DeleteAssetAsync(Guid themeId, Guid assetId, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var asset = await _db.ThemeAssets
            .Include(a => a.Theme)
            .FirstOrDefaultAsync(a => a.Id == assetId && a.ThemeId == themeId && a.Theme.TenantId == tenantId, ct);

        if (asset is null) return false;

        _db.ThemeAssets.Remove(asset);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted asset {AssetId} from theme {ThemeId}", assetId, themeId);

        return true;
    }

    // ── Presets ──────────────────────────────────────────────────

    /// <inheritdoc/>
    public IReadOnlyList<ThemePresetDto> GetPresets() => Presets;

    /// <inheritdoc/>
    public async Task<ThemeDetailDto?> ApplyPresetAsync(string presetName, CancellationToken ct = default)
    {
        if (!PresetValues.TryGetValue(presetName, out var preset))
            return null;

        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var theme = new Theme
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = presetName,
            IsActive = true,
            IsDefault = false,
            PrimaryColor = preset.Primary,
            SecondaryColor = preset.Secondary,
            AccentColor = preset.Accent,
            BackgroundColor = preset.Background,
            TextColor = preset.Text,
            ErrorColor = preset.Error,
            FontFamily = preset.Font,
            SettingsJson = "{}",
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.Themes.Add(theme);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Applied preset '{PresetName}' as theme {ThemeId} for tenant {TenantId}", presetName, theme.Id, tenantId);

        return MapToDetailDto(theme);
    }

    // ── Import / Export ──────────────────────────────────────────

    /// <inheritdoc/>
    public async Task<ThemeExportDto?> ExportThemeAsync(Guid themeId, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var theme = await _db.Themes
            .Include(t => t.Assets)
            .FirstOrDefaultAsync(t => t.Id == themeId && t.TenantId == tenantId, ct);

        if (theme is null) return null;

        var assetDtos = theme.Assets.Select(a => new ThemeAssetDataDto(
            a.Id,
            a.AssetType.ToString(),
            a.FileName,
            a.ContentType,
            a.DataBase64,
            a.CreatedAt
        )).ToList();

        return new ThemeExportDto(
            theme.Name,
            theme.PrimaryColor,
            theme.SecondaryColor,
            theme.AccentColor,
            theme.BackgroundColor,
            theme.TextColor,
            theme.ErrorColor,
            theme.FontFamily,
            theme.LogoUrl,
            theme.FaviconUrl,
            theme.CustomCss,
            theme.SettingsJson,
            assetDtos
        );
    }

    /// <inheritdoc/>
    public async Task<ThemeDetailDto> ImportThemeAsync(ThemeExportDto export, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var theme = new Theme
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = export.Name,
            IsActive = true,
            IsDefault = false,
            PrimaryColor = export.PrimaryColor,
            SecondaryColor = export.SecondaryColor,
            AccentColor = export.AccentColor,
            BackgroundColor = export.BackgroundColor,
            TextColor = export.TextColor,
            ErrorColor = export.ErrorColor,
            FontFamily = export.FontFamily,
            LogoUrl = export.LogoUrl,
            FaviconUrl = export.FaviconUrl,
            CustomCss = export.CustomCss,
            SettingsJson = export.SettingsJson ?? "{}",
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        if (export.Assets is { Count: > 0 })
        {
            foreach (var assetDto in export.Assets)
            {
                if (!Enum.TryParse<ThemeAssetType>(assetDto.AssetType, ignoreCase: true, out var assetType))
                    assetType = ThemeAssetType.Logo;

                theme.Assets.Add(new ThemeAsset
                {
                    Id = Guid.NewGuid(),
                    ThemeId = theme.Id,
                    AssetType = assetType,
                    FileName = assetDto.FileName,
                    ContentType = assetDto.ContentType,
                    DataBase64 = assetDto.DataBase64,
                    CreatedAt = DateTimeOffset.UtcNow
                });
            }
        }

        _db.Themes.Add(theme);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Imported theme {ThemeId} ('{Name}') for tenant {TenantId}", theme.Id, theme.Name, tenantId);

        return MapToDetailDto(theme);
    }

    // ── Private helpers ──────────────────────────────────────────

    private static ThemeDetailDto MapToDetailDto(Theme theme)
    {
        var assets = theme.Assets.Select(MapToAssetDto).ToList();

        return new ThemeDetailDto(
            theme.Id,
            theme.Name,
            theme.IsActive,
            theme.IsDefault,
            theme.PrimaryColor,
            theme.SecondaryColor,
            theme.AccentColor,
            theme.BackgroundColor,
            theme.TextColor,
            theme.ErrorColor,
            theme.FontFamily,
            theme.LogoUrl,
            theme.FaviconUrl,
            theme.CustomCss,
            theme.SettingsJson,
            assets,
            theme.CreatedAt,
            theme.UpdatedAt
        );
    }

    private static ThemeAssetDto MapToAssetDto(ThemeAsset asset)
    {
        return new ThemeAssetDto(
            asset.Id,
            asset.AssetType.ToString(),
            asset.FileName,
            asset.ContentType,
            asset.CreatedAt
        );
    }
}
