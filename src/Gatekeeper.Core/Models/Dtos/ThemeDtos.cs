using System.Text.Json.Serialization;
using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>Summary DTO for theme listing.</summary>
public sealed record ThemeDto(
    Guid Id,
    string Name,
    bool IsActive,
    bool IsDefault,
    string? PrimaryColor,
    DateTimeOffset CreatedAt);

/// <summary>Full theme DTO including all color/font/CSS properties.</summary>
public sealed record ThemeDetailDto(
    Guid Id,
    string Name,
    bool IsActive,
    bool IsDefault,
    string? PrimaryColor,
    string? SecondaryColor,
    string? AccentColor,
    string? BackgroundColor,
    string? TextColor,
    string? ErrorColor,
    string? FontFamily,
    string? LogoUrl,
    string? FaviconUrl,
    string? CustomCss,
    string? SettingsJson,
    List<ThemeAssetDto>? Assets,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt);

/// <summary>Asset summary DTO (without binary data).</summary>
public sealed record ThemeAssetDto(
    Guid Id,
    string AssetType,
    string FileName,
    string ContentType,
    DateTimeOffset CreatedAt);

/// <summary>Asset DTO including Base64-encoded binary data.</summary>
public sealed record ThemeAssetDataDto(
    Guid Id,
    string AssetType,
    string FileName,
    string ContentType,
    string DataBase64,
    DateTimeOffset CreatedAt);

/// <summary>Request to create or update a theme.</summary>
public sealed record SaveThemeRequest(
    string Name,
    bool IsActive,
    string? PrimaryColor,
    string? SecondaryColor,
    string? AccentColor,
    string? BackgroundColor,
    string? TextColor,
    string? ErrorColor,
    string? FontFamily,
    string? LogoUrl,
    string? FaviconUrl,
    string? CustomCss,
    string? SettingsJson);

/// <summary>Request to upload a theme asset.</summary>
public sealed record UploadThemeAssetRequest(
    string AssetType,
    string FileName,
    string ContentType,
    string DataBase64);

/// <summary>Theme export/import envelope containing full theme definition + assets.</summary>
public sealed record ThemeExportDto(
    string Name,
    string? PrimaryColor,
    string? SecondaryColor,
    string? AccentColor,
    string? BackgroundColor,
    string? TextColor,
    string? ErrorColor,
    string? FontFamily,
    string? LogoUrl,
    string? FaviconUrl,
    string? CustomCss,
    string? SettingsJson,
    List<ThemeAssetDataDto>? Assets);

/// <summary>Built-in theme preset summary.</summary>
public sealed record ThemePresetDto(
    string Name,
    string Description,
    string PrimaryColor);

/// <summary>Login page template summary DTO.</summary>
public sealed record LoginPageTemplateDto(
    Guid Id,
    string Name,
    string TemplateType,
    bool IsActive,
    DateTimeOffset CreatedAt);

/// <summary>Full login page template DTO.</summary>
public sealed record LoginPageTemplateDetailDto(
    Guid Id,
    string Name,
    string TemplateType,
    string HtmlTemplate,
    bool IsActive,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt);

/// <summary>Request to create or update a login page template.</summary>
public sealed record SaveLoginPageTemplateRequest(
    string Name,
    string TemplateType,
    string HtmlTemplate,
    bool IsActive);
