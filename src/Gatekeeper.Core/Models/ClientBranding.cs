namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents the visual branding configuration for an OAuth client application.
/// Used to customize the appearance of consent, login, and other hosted UI flows.
/// </summary>
public sealed class ClientBranding
{
    /// <summary>Unique database identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the owning <see cref="Client"/>.</summary>
    public Guid ClientId { get; set; }

    /// <summary>
    /// URL pointing to the client's logo image.
    /// Displayed on consent and login screens.
    /// </summary>
    public string? LogoUrl { get; set; }

    /// <summary>
    /// Primary brand color as a CSS hex code (e.g., "#007bff").
    /// Used to theme buttons and highlights on hosted UI pages.
    /// </summary>
    public string? PrimaryColor { get; set; }

    /// <summary>
    /// URL of the client's public homepage.
    /// Shown to end-users on consent screens so they can learn more about the application.
    /// </summary>
    public string? ClientUri { get; set; }

    /// <summary>
    /// URL of the client's privacy policy document.
    /// Linked from consent screens for user transparency.
    /// </summary>
    public string? PolicyUri { get; set; }

    /// <summary>
    /// URL of the client's terms of service document.
    /// Linked from consent screens for user transparency.
    /// </summary>
    public string? TosUri { get; set; }

    /// <summary>
    /// Contact email address for the client developer or support team.
    /// </summary>
    public string? ContactEmail { get; set; }

    /// <summary>Timestamp when the branding record was created.</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>Timestamp when the branding record was last updated. Null if never updated.</summary>
    public DateTime? UpdatedAt { get; set; }

    /// <summary>Navigation property to the owning <see cref="Client"/>.</summary>
    public Client Client { get; set; } = null!;
}
