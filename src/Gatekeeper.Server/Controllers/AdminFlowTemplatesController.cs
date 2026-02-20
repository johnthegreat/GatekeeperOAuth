using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for managing authentication flow templates.
/// </summary>
[FeatureGate(FeatureGateKeys.FlowDesigner)]
[ApiController]
[Route("api/v1/admin/flow-templates")]
public sealed class AdminFlowTemplatesController : ControllerBase
{
    private readonly IFlowTemplateService _templateService;
    private readonly ITenantProvider _tenantProvider;

    public AdminFlowTemplatesController(IFlowTemplateService templateService, ITenantProvider tenantProvider)
    {
        _templateService = templateService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>Lists all templates available to the current tenant.</summary>
    [HttpGet]
    public async Task<IActionResult> ListTemplates(CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var templates = await _templateService.ListTemplatesAsync(tenantId, ct);
        return Ok(templates);
    }

    /// <summary>Gets a template by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetTemplate(Guid id, CancellationToken ct)
    {
        var template = await _templateService.GetTemplateAsync(id, ct);
        if (template is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = "Template not found" });
        return Ok(template);
    }

    /// <summary>Creates a template from an existing flow.</summary>
    [HttpPost("from-flow")]
    public async Task<IActionResult> CreateFromFlow([FromBody] CreateFromFlowRequest request, CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        try
        {
            var template = await _templateService.CreateFromFlowAsync(request.FlowId, tenantId, request.Name, request.Description, request.Category, ct);
            return Created($"api/v1/admin/flow-templates/{template.Id}", template);
        }
        catch (System.Collections.Generic.KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = ex.Message });
        }
    }

    /// <summary>Creates a custom template directly.</summary>
    [HttpPost]
    public async Task<IActionResult> CreateTemplate([FromBody] CreateTemplateRequest request, CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var template = await _templateService.CreateTemplateAsync(new Core.Models.FlowTemplate
        {
            TenantId = tenantId,
            Name = request.Name,
            Description = request.Description,
            Category = request.Category,
            StepsJson = request.StepsJson ?? "[]",
            GraphJson = request.GraphJson,
            IsBuiltIn = false
        }, ct);
        return Created($"api/v1/admin/flow-templates/{template.Id}", template);
    }

    /// <summary>Deletes a tenant-specific template.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> DeleteTemplate(Guid id, CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var deleted = await _templateService.DeleteTemplateAsync(id, tenantId, ct);
        if (!deleted)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = "Template not found or is built-in" });
        return NoContent();
    }

    /// <summary>Instantiates a template into a new flow.</summary>
    [HttpPost("{id:guid}/instantiate")]
    public async Task<IActionResult> InstantiateTemplate(Guid id, [FromBody] InstantiateRequest request, CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        try
        {
            var flow = await _templateService.InstantiateTemplateAsync(id, tenantId, request.FlowName, ct);
            return Created($"api/v1/admin/auth-flows/{flow.Id}", new
            {
                id = flow.Id,
                name = flow.Name,
                description = flow.Description,
                is_active = flow.IsActive
            });
        }
        catch (System.Collections.Generic.KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = ex.Message });
        }
    }

    /// <summary>Exports a flow as portable JSON.</summary>
    [HttpPost("export/{flowId:guid}")]
    public async Task<IActionResult> ExportFlow(Guid flowId, CancellationToken ct)
    {
        try
        {
            var json = await _templateService.ExportFlowAsync(flowId, ct);
            return Ok(System.Text.Json.JsonDocument.Parse(json).RootElement);
        }
        catch (System.Collections.Generic.KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = ex.Message });
        }
    }

    /// <summary>Imports a flow from portable JSON.</summary>
    [HttpPost("import")]
    public async Task<IActionResult> ImportFlow([FromBody] ImportFlowRequest request, CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        try
        {
            var flow = await _templateService.ImportFlowAsync(tenantId, request.ExportJson, ct);
            return Created($"api/v1/admin/auth-flows/{flow.Id}", new
            {
                id = flow.Id,
                name = flow.Name,
                description = flow.Description,
                is_active = flow.IsActive
            });
        }
        catch (System.Text.Json.JsonException)
        {
            return BadRequest(new ProblemDetails { Status = 400, Title = "Bad Request", Detail = "Invalid JSON format" });
        }
    }
}

/// <summary>Request to create a template from a flow.</summary>
public sealed record CreateFromFlowRequest(Guid FlowId, string Name, string? Description, string? Category);

/// <summary>Request to create a custom template.</summary>
public sealed record CreateTemplateRequest(string Name, string? Description, string? Category, string? StepsJson, string? GraphJson);

/// <summary>Request to instantiate a template.</summary>
public sealed record InstantiateRequest(string FlowName);

/// <summary>Request to import a flow.</summary>
public sealed record ImportFlowRequest(string ExportJson);
