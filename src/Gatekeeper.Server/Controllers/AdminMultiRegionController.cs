using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for multi-region deployment management.
/// </summary>
[FeatureGate(FeatureGateKeys.MultiRegion)]
[ApiController]
[Route("api/v1/admin/multi-region")]
public sealed class AdminMultiRegionController : ControllerBase
{
    private readonly IMultiRegionService _multiRegionService;
    private readonly ITenantProvider _tenantProvider;

    public AdminMultiRegionController(
        IMultiRegionService multiRegionService,
        ITenantProvider tenantProvider)
    {
        _multiRegionService = multiRegionService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>Gets the data residency policy for the current tenant.</summary>
    [HttpGet("policy")]
    public async Task<IActionResult> GetPolicy(CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var policy = await _multiRegionService.GetPolicyAsync(tenantId, ct);
        if (policy is null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = "No data residency policy configured" });
        return Ok(policy);
    }

    /// <summary>Creates or updates a data residency policy.</summary>
    [HttpPut("policy")]
    public async Task<IActionResult> UpsertPolicy([FromBody] DataResidencyPolicy policy, CancellationToken ct = default)
    {
        policy.TenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var result = await _multiRegionService.UpsertPolicyAsync(policy, ct);
        return Ok(result);
    }

    /// <summary>Deletes a data residency policy.</summary>
    [HttpDelete("policy/{policyId:guid}")]
    public async Task<IActionResult> DeletePolicy(Guid policyId, CancellationToken ct = default)
    {
        var deleted = await _multiRegionService.DeletePolicyAsync(policyId, ct);
        if (!deleted)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Policy {policyId} not found" });
        return NoContent();
    }

    /// <summary>Evaluates region routing for the current tenant.</summary>
    [HttpPost("routing/evaluate")]
    public async Task<IActionResult> EvaluateRouting([FromBody] EvaluateRoutingRequest request, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var result = await _multiRegionService.EvaluateRoutingAsync(tenantId, request.RequestRegion, ct);
        return Ok(result);
    }

    /// <summary>Gets health status of all regions.</summary>
    [HttpGet("health")]
    public async Task<IActionResult> GetRegionHealth(CancellationToken ct = default)
    {
        var health = await _multiRegionService.GetRegionHealthAsync(ct);
        return Ok(health);
    }

    /// <summary>Validates whether a token from one region is valid in another.</summary>
    [HttpPost("token/validate-region")]
    public async Task<IActionResult> ValidateTokenRegion([FromBody] ValidateTokenRegionRequest request, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var isValid = await _multiRegionService.ValidateTokenRegionAsync(tenantId, request.TokenRegion, request.RequestRegion, ct);
        return Ok(new { valid = isValid });
    }
}

/// <summary>Request to evaluate region routing.</summary>
public sealed record EvaluateRoutingRequest(string RequestRegion);

/// <summary>Request to validate token region.</summary>
public sealed record ValidateTokenRegionRequest(string TokenRegion, string RequestRegion);
