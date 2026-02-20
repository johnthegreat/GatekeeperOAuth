using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for managing authentication flow version history.
/// </summary>
[FeatureGate(FeatureGateKeys.FlowDesigner)]
[ApiController]
[Route("api/v1/admin/flows/{flowId:guid}/versions")]
public sealed class AdminFlowVersionsController : ControllerBase
{
    private readonly IFlowVersionService _versionService;
    private readonly ITenantProvider _tenantProvider;

    public AdminFlowVersionsController(IFlowVersionService versionService, ITenantProvider tenantProvider)
    {
        _versionService = versionService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>Lists all versions for a flow.</summary>
    [HttpGet]
    public async Task<IActionResult> ListVersions(Guid flowId, CancellationToken ct)
    {
        var versions = await _versionService.ListVersionsAsync(flowId, ct);
        return Ok(versions);
    }

    /// <summary>Creates a new version snapshot.</summary>
    [HttpPost]
    public async Task<IActionResult> CreateVersion(Guid flowId, [FromBody] CreateVersionRequest request, CancellationToken ct)
    {
        try
        {
            var version = await _versionService.CreateVersionAsync(flowId, request.CreatedBy, request.ChangeDescription, ct);
            return Created($"api/v1/admin/flows/{flowId}/versions/{version.Id}", new
            {
                id = version.Id,
                flowId = version.FlowId,
                versionNumber = version.VersionNumber,
                createdAt = version.CreatedAt,
                createdBy = version.CreatedBy,
                changeDescription = version.ChangeDescription
            });
        }
        catch (System.Collections.Generic.KeyNotFoundException)
        {
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Flow {flowId} not found" });
        }
    }

    /// <summary>Gets a specific version with full snapshots.</summary>
    [HttpGet("{versionId:guid}")]
    public async Task<IActionResult> GetVersion(Guid flowId, Guid versionId, CancellationToken ct)
    {
        var version = await _versionService.GetVersionAsync(flowId, versionId, ct);
        if (version is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = "Version not found" });
        return Ok(version);
    }

    /// <summary>Rolls back the flow to a previous version.</summary>
    [HttpPost("{versionId:guid}/rollback")]
    public async Task<IActionResult> Rollback(Guid flowId, Guid versionId, [FromBody] RollbackRequest? request, CancellationToken ct)
    {
        try
        {
            var version = await _versionService.RollbackToVersionAsync(flowId, versionId, request?.RolledBackBy, ct);
            return Ok(new
            {
                id = version.Id,
                flowId = version.FlowId,
                versionNumber = version.VersionNumber,
                createdAt = version.CreatedAt,
                createdBy = version.CreatedBy,
                changeDescription = version.ChangeDescription
            });
        }
        catch (System.Collections.Generic.KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = ex.Message });
        }
    }

    /// <summary>Compares two versions of a flow.</summary>
    [HttpGet("diff")]
    public async Task<IActionResult> DiffVersions(Guid flowId, [FromQuery] int from, [FromQuery] int to, CancellationToken ct)
    {
        var diff = await _versionService.DiffVersionsAsync(flowId, from, to, ct);
        if (diff is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = "One or both versions not found" });
        return Ok(diff);
    }
}

/// <summary>Request to create a version snapshot.</summary>
public sealed record CreateVersionRequest(string? CreatedBy, string? ChangeDescription);

/// <summary>Request for rollback.</summary>
public sealed record RollbackRequest(string? RolledBackBy);
