using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Customizable HTML template for a specific page type (login, registration, consent, etc.)
/// rendered by the hosted login page engine with theme variables and form fields.
/// </summary>
public sealed class LoginPageTemplate
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the owning tenant.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Human-readable template name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Page type this template applies to.</summary>
    public LoginPageTemplateType TemplateType { get; set; }

    /// <summary>
    /// HTML template body using Mustache-style placeholders (e.g. {{primaryColor}}, {{logoUrl}}, {{csrfToken}}).
    /// </summary>
    public string HtmlTemplate { get; set; } = string.Empty;

    /// <summary>Whether this template is the active template for its type within the tenant.</summary>
    public bool IsActive { get; set; } = true;

    /// <summary>Timestamp when the template was created.</summary>
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>Timestamp when the template was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}
