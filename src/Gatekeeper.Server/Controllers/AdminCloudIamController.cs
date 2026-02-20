using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for managing Cloud IAM trust relationships.
/// </summary>
[FeatureGate(FeatureGateKeys.CloudIam)]
[ApiController]
[Route("api/v1/admin/cloud-iam")]
public sealed class AdminCloudIamController : ControllerBase
{
    private readonly ICloudIamTokenExchangeService _service;
    private readonly ITenantProvider _tenantProvider;

    public AdminCloudIamController(
        ICloudIamTokenExchangeService service,
        ITenantProvider tenantProvider)
    {
        _service = service;
        _tenantProvider = tenantProvider;
    }

    /// <summary>
    /// List trust relationships for a client.
    /// GET /api/v1/admin/cloud-iam/clients/{clientId}/trusts
    /// </summary>
    [HttpGet("clients/{clientId:guid}/trusts")]
    public async Task<IActionResult> List(Guid clientId, CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var trusts = await _service.GetTrustRelationshipsAsync(clientId, tenantId, ct);
        return Ok(trusts);
    }

    /// <summary>
    /// Create a trust relationship.
    /// POST /api/v1/admin/cloud-iam/trusts
    /// </summary>
    [HttpPost("trusts")]
    public async Task<IActionResult> Create(
        [FromBody] CloudIamTrustRelationship trust,
        CancellationToken ct)
    {
        trust.TenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var created = await _service.CreateTrustRelationshipAsync(trust, ct);
        return CreatedAtAction(nameof(List), new { clientId = created.ClientId }, created);
    }

    /// <summary>
    /// Update a trust relationship.
    /// PUT /api/v1/admin/cloud-iam/trusts/{id}
    /// </summary>
    [HttpPut("trusts/{id:guid}")]
    public async Task<IActionResult> Update(
        Guid id,
        [FromBody] CloudIamTrustRelationship trust,
        CancellationToken ct)
    {
        trust.Id = id;
        trust.TenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var updated = await _service.UpdateTrustRelationshipAsync(trust, ct);
        if (updated is null)
            return NotFound(new ProblemDetails
            {
                Title = "Not found",
                Detail = $"Trust relationship {id} not found.",
                Status = 404
            });
        return Ok(updated);
    }

    /// <summary>
    /// Delete a trust relationship.
    /// DELETE /api/v1/admin/cloud-iam/trusts/{id}
    /// </summary>
    [HttpDelete("trusts/{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var deleted = await _service.DeleteTrustRelationshipAsync(id, tenantId, ct);
        if (!deleted)
            return NotFound(new ProblemDetails
            {
                Title = "Not found",
                Detail = $"Trust relationship {id} not found.",
                Status = 404
            });
        return NoContent();
    }
}
