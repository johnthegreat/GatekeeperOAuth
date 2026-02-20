using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages custom form definitions — CRUD, submission validation, and retrieval by type.
/// </summary>
public interface IFormBuilderService
{
    /// <summary>Lists all forms for the current tenant.</summary>
    Task<List<CustomFormDto>> ListFormsAsync(Guid tenantId, CancellationToken ct);

    /// <summary>Gets a single form by ID with full detail.</summary>
    Task<CustomFormDetailDto?> GetFormAsync(Guid formId, CancellationToken ct);

    /// <summary>Gets the active form for a given form type within a tenant.</summary>
    Task<CustomFormDetailDto?> GetFormByTypeAsync(Guid tenantId, FormType formType, CancellationToken ct);

    /// <summary>Creates a new form definition.</summary>
    Task<CustomFormDetailDto> CreateFormAsync(Guid tenantId, SaveCustomFormRequest request, CancellationToken ct);

    /// <summary>Updates an existing form definition.</summary>
    Task<CustomFormDetailDto?> UpdateFormAsync(Guid formId, SaveCustomFormRequest request, CancellationToken ct);

    /// <summary>Deletes a form by ID.</summary>
    Task<bool> DeleteFormAsync(Guid formId, CancellationToken ct);

    /// <summary>
    /// Validates a form submission (field values) against the form's validation rules.
    /// </summary>
    Task<FormSubmissionValidationResult> ValidateSubmissionAsync(
        Guid formId,
        Dictionary<string, string> fieldValues,
        CancellationToken ct);

    /// <summary>
    /// Returns the renderable definition (fields with conditional visibility evaluated)
    /// for a public-facing form.
    /// </summary>
    Task<FormRenderDto?> RenderFormAsync(Guid formId, Dictionary<string, object>? contextVariables, CancellationToken ct);
}
