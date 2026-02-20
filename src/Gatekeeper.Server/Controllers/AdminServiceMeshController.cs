using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for managing BeyondCorp access policies.
/// </summary>
[FeatureGate(FeatureGateKeys.ServiceMesh)]
[ApiController]
[Route("api/v1/admin/service-mesh")]
public sealed class AdminServiceMeshController : ControllerBase
{
    private readonly IServiceMeshAuthAdapter _adapter;
    private readonly ITenantProvider _tenantProvider;

    public AdminServiceMeshController(
        IServiceMeshAuthAdapter adapter,
        ITenantProvider tenantProvider)
    {
        _adapter = adapter;
        _tenantProvider = tenantProvider;
    }

    /// <summary>List all BeyondCorp access policies.</summary>
    [HttpGet("policies")]
    public async Task<IActionResult> ListPolicies(CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        return Ok(await _adapter.GetPoliciesAsync(tenantId, ct));
    }

    /// <summary>Create a BeyondCorp access policy.</summary>
    [HttpPost("policies")]
    public async Task<IActionResult> CreatePolicy(
        [FromBody] BeyondCorpAccessPolicy policy,
        CancellationToken ct)
    {
        policy.TenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var created = await _adapter.CreatePolicyAsync(policy, ct);
        return CreatedAtAction(nameof(ListPolicies), new { }, created);
    }

    /// <summary>Update a BeyondCorp access policy.</summary>
    [HttpPut("policies/{id:guid}")]
    public async Task<IActionResult> UpdatePolicy(
        Guid id,
        [FromBody] BeyondCorpAccessPolicy policy,
        CancellationToken ct)
    {
        policy.Id = id;
        policy.TenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var updated = await _adapter.UpdatePolicyAsync(policy, ct);
        return updated is null ? NotFound() : Ok(updated);
    }

    /// <summary>Delete a BeyondCorp access policy.</summary>
    [HttpDelete("policies/{id:guid}")]
    public async Task<IActionResult> DeletePolicy(Guid id, CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        return await _adapter.DeletePolicyAsync(id, tenantId, ct) ? NoContent() : NotFound();
    }
}
