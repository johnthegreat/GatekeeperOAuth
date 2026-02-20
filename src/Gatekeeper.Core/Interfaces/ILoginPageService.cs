using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages login page templates and renders them with theme variables, form fields, and CSRF tokens.
/// </summary>
public interface ILoginPageService
{
    /// <summary>Lists all templates for the current tenant.</summary>
    Task<IReadOnlyList<LoginPageTemplateDto>> ListTemplatesAsync(CancellationToken ct = default);

    /// <summary>Gets a template by ID.</summary>
    Task<LoginPageTemplateDetailDto?> GetTemplateAsync(Guid templateId, CancellationToken ct = default);

    /// <summary>Creates a new template.</summary>
    Task<LoginPageTemplateDetailDto> CreateTemplateAsync(SaveLoginPageTemplateRequest request, CancellationToken ct = default);

    /// <summary>Updates an existing template.</summary>
    Task<LoginPageTemplateDetailDto?> UpdateTemplateAsync(Guid templateId, SaveLoginPageTemplateRequest request, CancellationToken ct = default);

    /// <summary>Deletes a template.</summary>
    Task<bool> DeleteTemplateAsync(Guid templateId, CancellationToken ct = default);

    /// <summary>
    /// Renders a page by type using the active template for the current tenant,
    /// merging theme variables and the provided context variables into Mustache placeholders.
    /// </summary>
    /// <param name="pageType">The page type to render (e.g. "Login", "Consent").</param>
    /// <param name="variables">Context variables to merge (e.g. csrfToken, clientName, errorMessage).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Rendered HTML string, or null if no active template exists for the type.</returns>
    Task<string?> RenderPageAsync(string pageType, Dictionary<string, string>? variables = null, CancellationToken ct = default);
}
