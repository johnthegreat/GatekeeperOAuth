using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for the visual authentication flow graph designer.
/// </summary>
[FeatureGate(FeatureGateKeys.FlowDesigner)]
[ApiController]
[Route("api/v1/admin/flows/{flowId:guid}/graph")]
public sealed class AdminFlowDesignerController : ControllerBase
{
    private readonly IFlowDesignerService _designerService;

    public AdminFlowDesignerController(IFlowDesignerService designerService)
    {
        _designerService = designerService;
    }

    /// <summary>Gets the visual graph for a flow.</summary>
    [HttpGet]
    public async Task<IActionResult> GetGraph(Guid flowId, CancellationToken ct)
    {
        var graph = await _designerService.GetGraphAsync(flowId, ct);
        if (graph is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Flow {flowId} not found" });
        return Ok(graph);
    }

    /// <summary>Saves (replaces) the visual graph for a flow.</summary>
    [HttpPut]
    public async Task<IActionResult> SaveGraph(Guid flowId, [FromBody] SaveFlowGraphRequest request, CancellationToken ct)
    {
        try
        {
            var graph = await _designerService.SaveGraphAsync(flowId, request, ct);
            return Ok(graph);
        }
        catch (System.Collections.Generic.KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = ex.Message });
        }
    }

    /// <summary>Validates the flow graph structure.</summary>
    [HttpPost("validate")]
    public async Task<IActionResult> ValidateGraph(Guid flowId, CancellationToken ct)
    {
        var result = await _designerService.ValidateGraphAsync(flowId, ct);
        return Ok(result);
    }

    /// <summary>Compiles the graph into the flat step list and updates the flow's StepsJson.</summary>
    [HttpPost("compile")]
    public async Task<IActionResult> CompileGraph(Guid flowId, CancellationToken ct)
    {
        try
        {
            var steps = await _designerService.CompileGraphAsync(flowId, ct);
            return Ok(new { steps, stepCount = steps.Count });
        }
        catch (System.Collections.Generic.KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = ex.Message });
        }
    }
}
