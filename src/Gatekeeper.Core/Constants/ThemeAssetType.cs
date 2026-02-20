namespace Gatekeeper.Core.Constants;

/// <summary>
/// Types of assets that can be associated with a theme.
/// </summary>
public enum ThemeAssetType
{
    /// <summary>Logo image.</summary>
    Logo = 0,

    /// <summary>Favicon (browser tab icon).</summary>
    Favicon = 1,

    /// <summary>Background image for login/hosted pages.</summary>
    BackgroundImage = 2,

    /// <summary>Custom web font file.</summary>
    CustomFont = 3
}
