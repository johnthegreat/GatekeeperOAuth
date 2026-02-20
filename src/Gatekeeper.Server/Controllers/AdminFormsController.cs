using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin CRUD endpoints for managing custom form definitions (Phase 9.07).
/// All operations are tenant-scoped.
/// </summary>
[FeatureGate(FeatureGateKeys.FormBuilder)]
[ApiController]
[Route("api/v1/admin/forms")]
public sealed class AdminFormsController : ControllerBase
{
    private readonly IFormBuilderService _formService;
    private readonly ITenantProvider _tenantProvider;

    public AdminFormsController(IFormBuilderService formService, ITenantProvider tenantProvider)
    {
        _formService = formService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>Lists all forms for the current tenant.</summary>
    [HttpGet]
    public async Task<IActionResult> ListForms(CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var forms = await _formService.ListFormsAsync(tenantId, ct);
        return Ok(forms);
    }

    /// <summary>Creates a new form definition.</summary>
    [HttpPost]
    public async Task<IActionResult> CreateForm([FromBody] SaveCustomFormRequest request, CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var form = await _formService.CreateFormAsync(tenantId, request, ct);
        return CreatedAtAction(nameof(GetForm), new { id = form.Id }, form);
    }

    /// <summary>Gets a single form by ID with full field and rule detail.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetForm(Guid id, CancellationToken ct)
    {
        var form = await _formService.GetFormAsync(id, ct);
        if (form is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Form {id} not found." });
        return Ok(form);
    }

    /// <summary>Updates an existing form definition.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> UpdateForm(Guid id, [FromBody] SaveCustomFormRequest request, CancellationToken ct)
    {
        var form = await _formService.UpdateFormAsync(id, request, ct);
        if (form is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Form {id} not found." });
        return Ok(form);
    }

    /// <summary>Deletes a form by ID.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> DeleteForm(Guid id, CancellationToken ct)
    {
        var deleted = await _formService.DeleteFormAsync(id, ct);
        if (!deleted)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Form {id} not found." });
        return NoContent();
    }

    /// <summary>Gets the active form for a given form type within the current tenant.</summary>
    [HttpGet("by-type/{type}")]
    public async Task<IActionResult> GetFormByType(string type, CancellationToken ct)
    {
        if (!Enum.TryParse<FormType>(type, ignoreCase: true, out var formType))
        {
            return BadRequest(new ProblemDetails
            {
                Status = 400,
                Title = "Bad Request",
                Detail = $"Unknown form type '{type}'. Valid values: {string.Join(", ", Enum.GetNames<FormType>())}."
            });
        }

        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var form = await _formService.GetFormByTypeAsync(tenantId, formType, ct);
        if (form is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"No active form of type '{type}' found." });
        return Ok(form);
    }
}
