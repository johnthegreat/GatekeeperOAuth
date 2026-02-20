using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a per-tenant visual theme defining colors, typography, logos, and CSS overrides
/// for hosted login pages and other user-facing UI.
/// </summary>
public sealed class Theme
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the owning tenant.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Human-readable theme name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Whether this theme is enabled for use.</summary>
    public bool IsActive { get; set; } = true;

    /// <summary>Whether this is the default theme for the tenant. Only one theme per tenant can be default.</summary>
    public bool IsDefault { get; set; }

    /// <summary>Primary brand color as CSS hex (e.g. "#007bff").</summary>
    public string? PrimaryColor { get; set; }

    /// <summary>Secondary brand color as CSS hex.</summary>
    public string? SecondaryColor { get; set; }

    /// <summary>Accent / highlight color as CSS hex.</summary>
    public string? AccentColor { get; set; }

    /// <summary>Background color as CSS hex.</summary>
    public string? BackgroundColor { get; set; }

    /// <summary>Primary text color as CSS hex.</summary>
    public string? TextColor { get; set; }

    /// <summary>Error / danger color as CSS hex.</summary>
    public string? ErrorColor { get; set; }

    /// <summary>Font family name (e.g. "Inter, sans-serif").</summary>
    public string? FontFamily { get; set; }

    /// <summary>URL to the logo image.</summary>
    public string? LogoUrl { get; set; }

    /// <summary>URL to the favicon.</summary>
    public string? FaviconUrl { get; set; }

    /// <summary>Custom CSS overrides appended after generated CSS variables.</summary>
    public string? CustomCss { get; set; }

    /// <summary>Additional settings stored as JSON.</summary>
    public string SettingsJson { get; set; } = "{}";

    /// <summary>Timestamp when the theme was created.</summary>
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>Timestamp when the theme was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>Navigation property — assets belonging to this theme.</summary>
    public List<ThemeAsset> Assets { get; set; } = [];
}
