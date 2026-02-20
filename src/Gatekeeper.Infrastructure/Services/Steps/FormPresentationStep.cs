using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services.Steps;

/// <summary>
/// Authentication flow step that pauses the flow to present a custom form to the
/// user and validates the submitted field values before allowing the flow to proceed.
/// </summary>
/// <remarks>
/// <para>
/// On first execution (no form response in context) the step returns
/// <see cref="AuthFlowStepResult.Success"/> = <c>false</c> with a
/// <c>form://{formId}</c> redirect URI. The orchestrator recognises a non-null
/// <see cref="AuthFlowStepResult.RedirectUri"/> on a failed result as a pause
/// signal and surfaces a <c>RequiredAction</c> of <c>"FormPresentation"</c> to
/// the caller.
/// </para>
/// <para>
/// When the user submits the form, the caller must resume the flow with the
/// following entries merged into <see cref="AuthFlowContext.Parameters"/>:
/// <list type="bullet">
///   <item><term>form_submitted</term><description>Set to <c>"true"</c>.</description></item>
///   <item><term>field_{fieldId}</term><description>One entry per submitted field, prefixed with <c>field_</c>.</description></item>
/// </list>
/// </para>
/// </remarks>
public sealed class FormPresentationStep : IAuthFlowStep
{
    private readonly IFormBuilderService _formService;
    private readonly ILogger<FormPresentationStep> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="FormPresentationStep"/>.
    /// </summary>
    /// <param name="formService">Service used to validate form submissions.</param>
    /// <param name="logger">Logger for diagnostics.</param>
    public FormPresentationStep(IFormBuilderService formService, ILogger<FormPresentationStep> logger)
    {
        _formService = formService;
        _logger = logger;
    }

    /// <inheritdoc />
    /// <remarks>
    /// The step order is governed by the flow definition stored in the database,
    /// not by the implementation. This property is unused by the orchestrator.
    /// </remarks>
    public int Order => 0;

    /// <inheritdoc />
    public async Task<AuthFlowStepResult> ExecuteAsync(AuthFlowContext context, CancellationToken ct)
    {
        // Extract form_id from step config (merged into Parameters by the orchestrator)
        if (!context.Parameters.TryGetValue("form_id", out string? formIdStr) ||
            !Guid.TryParse(formIdStr, out Guid formId))
        {
            _logger.LogWarning(
                "FormPresentationStep: missing or invalid 'form_id' in step config for client '{ClientId}'",
                context.ClientId);

            return new AuthFlowStepResult(false, null, "FormPresentation step requires 'form_id' in config");
        }

        // Check whether the user has already submitted the form in this request
        if (context.Parameters.TryGetValue("form_submitted", out string? submitted) &&
            string.Equals(submitted, "true", StringComparison.OrdinalIgnoreCase))
        {
            return await ValidateSubmissionAsync(formId, context, ct);
        }

        // First pass — pause the flow so the caller can present the form
        _logger.LogInformation(
            "FormPresentationStep: pausing flow for form {FormId} (client '{ClientId}')",
            formId, context.ClientId);

        return new AuthFlowStepResult(false, $"form://{formId}");
    }

    // ── Private helpers ─────────────────────────────────────────────

    /// <summary>
    /// Collects submitted field values from the context parameters and validates
    /// them against the form's configured validation rules.
    /// </summary>
    private async Task<AuthFlowStepResult> ValidateSubmissionAsync(
        Guid formId,
        AuthFlowContext context,
        CancellationToken ct)
    {
        // Collect field values from parameters — keys are prefixed with "field_"
        var fieldValues = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (KeyValuePair<string, string> kvp in context.Parameters)
        {
            if (kvp.Key.StartsWith("field_", StringComparison.OrdinalIgnoreCase))
            {
                fieldValues[kvp.Key[6..]] = kvp.Value;
            }
        }

        FormSubmissionValidationResult result =
            await _formService.ValidateSubmissionAsync(formId, fieldValues, ct);

        if (!result.IsValid)
        {
            string errors = string.Join("; ", result.Errors.Select(e => $"{e.FieldId}: {e.ErrorMessage}"));

            _logger.LogWarning(
                "FormPresentationStep: form {FormId} submission failed validation for client '{ClientId}': {Errors}",
                formId, context.ClientId, errors);

            // Return the form URI again so the caller can re-present the form with the errors
            return new AuthFlowStepResult(false, $"form://{formId}", $"Validation failed: {errors}");
        }

        _logger.LogInformation(
            "FormPresentationStep: form {FormId} submission validated successfully for client '{ClientId}'",
            formId, context.ClientId);

        return new AuthFlowStepResult(true);
    }
}
