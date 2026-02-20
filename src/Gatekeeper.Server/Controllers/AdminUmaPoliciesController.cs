using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Services;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin CRUD for UMA 2.0 policies.
/// </summary>
[FeatureGate(FeatureGateKeys.Uma)]
[ApiController]
[Route("api/v1/admin/uma/policies")]
public sealed class AdminUmaPoliciesController : ControllerBase
{
    private readonly IUmaPolicyService _policyService;
    private readonly ITenantProvider _tenantProvider;

    public AdminUmaPoliciesController(IUmaPolicyService policyService, ITenantProvider tenantProvider)
    {
        _policyService = policyService;
        _tenantProvider = tenantProvider;
    }

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] UmaPolicyRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        UmaPolicy policy = await _policyService.CreateAsync(
            tenantId, request.ResourceId, request.Name, request.Scopes, request.ClaimantConditionsJson, ct);
        return Created($"/api/v1/admin/uma/policies/{policy.Id}", new UmaPolicyResponse(policy));
    }

    [HttpGet("{id:guid}")]
    public async Task<IActionResult> Get(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        UmaPolicy? policy = await _policyService.GetByIdAsync(tenantId, id, ct);
        if (policy is null) return NotFound();
        return Ok(new UmaPolicyResponse(policy));
    }

    [HttpGet]
    public async Task<IActionResult> ListByResource([FromQuery] Guid resourceId, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<UmaPolicy> policies = await _policyService.ListByResourceAsync(tenantId, resourceId, ct);
        return Ok(policies.Select(p => new UmaPolicyResponse(p)));
    }

    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(Guid id, [FromBody] UmaPolicyRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        UmaPolicy? policy = await _policyService.UpdateAsync(
            tenantId, id, request.Name, request.Scopes, request.ClaimantConditionsJson, ct);
        if (policy is null) return NotFound();
        return Ok(new UmaPolicyResponse(policy));
    }

    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        bool deleted = await _policyService.DeleteAsync(tenantId, id, ct);
        if (!deleted) return NotFound();
        return NoContent();
    }
}

/// <summary>Request body for UMA policy operations.</summary>
public sealed record UmaPolicyRequest(
    Guid ResourceId,
    string Name,
    string Scopes,
    string? ClaimantConditionsJson);

/// <summary>Response for UMA policy.</summary>
public sealed record UmaPolicyResponse(
    Guid Id,
    Guid ResourceId,
    string Name,
    string Scopes,
    string? ClaimantConditionsJson)
{
    public UmaPolicyResponse(UmaPolicy p)
        : this(p.Id, p.ResourceId, p.Name, p.Scopes, p.ClaimantConditionsJson)
    {
    }
}
