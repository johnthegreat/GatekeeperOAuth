using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Binary asset (logo, favicon, background image, custom font) associated with a <see cref="Theme"/>.
/// Stored as Base64-encoded data to avoid external file storage dependencies.
/// </summary>
public sealed class ThemeAsset
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the owning <see cref="Theme"/>.</summary>
    public Guid ThemeId { get; set; }

    /// <summary>Type of asset.</summary>
    public ThemeAssetType AssetType { get; set; }

    /// <summary>Original file name (e.g. "logo.png").</summary>
    public string FileName { get; set; } = string.Empty;

    /// <summary>MIME content type (e.g. "image/png").</summary>
    public string ContentType { get; set; } = string.Empty;

    /// <summary>Base64-encoded binary content of the asset.</summary>
    public string DataBase64 { get; set; } = string.Empty;

    /// <summary>Timestamp when the asset was uploaded.</summary>
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>Navigation property to the owning theme.</summary>
    public Theme Theme { get; set; } = null!;
}
