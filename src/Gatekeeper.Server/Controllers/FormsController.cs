using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Public endpoints for rendering custom forms and validating field submissions (Phase 9.07).
/// These routes are exempt from AdminApiKeyMiddleware authentication.
/// </summary>
[FeatureGate(FeatureGateKeys.FormBuilder)]
[ApiController]
[Route("api/v1/forms")]
public sealed class FormsController : ControllerBase
{
    private readonly IFormBuilderService _formService;

    public FormsController(IFormBuilderService formService)
    {
        _formService = formService;
    }

    /// <summary>
    /// Returns the renderable form definition with fields filtered by conditional visibility.
    /// Accepts optional context variables as query parameters for visibility evaluation.
    /// </summary>
    [HttpGet("{id:guid}/render")]
    public async Task<IActionResult> RenderForm(
        Guid id,
        [FromQuery] Dictionary<string, string>? context,
        CancellationToken ct)
    {
        // Convert string query params to object dict for visibility evaluation.
        Dictionary<string, object>? contextVariables = context is { Count: > 0 }
            ? context.ToDictionary(kv => kv.Key, kv => (object)kv.Value)
            : null;

        var render = await _formService.RenderFormAsync(id, contextVariables, ct);
        if (render is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Form {id} not found." });
        return Ok(render);
    }

    /// <summary>
    /// Validates a field-value submission against the form's configured validation rules.
    /// Returns a validation result with per-field errors.
    /// </summary>
    [HttpPost("{id:guid}/submit")]
    public async Task<IActionResult> SubmitForm(
        Guid id,
        [FromBody] Dictionary<string, string> fieldValues,
        CancellationToken ct)
    {
        try
        {
            var result = await _formService.ValidateSubmissionAsync(id, fieldValues, ct);
            return Ok(result);
        }
        catch (System.Collections.Generic.KeyNotFoundException)
        {
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Form {id} not found." });
        }
    }
}
