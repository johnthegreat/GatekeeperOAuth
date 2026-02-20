using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Services;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Resource owner self-service UMA policy management.
/// Allows users to manage sharing policies on their own resources.
/// </summary>
[FeatureGate(FeatureGateKeys.Uma)]
[ApiController]
[Route("api/v1/me/uma/resources")]
public sealed class MeUmaResourcesController : ControllerBase
{
    private readonly IUmaResourceService _resourceService;
    private readonly IUmaPolicyService _policyService;
    private readonly ITenantProvider _tenantProvider;

    public MeUmaResourcesController(
        IUmaResourceService resourceService,
        IUmaPolicyService policyService,
        ITenantProvider tenantProvider)
    {
        _resourceService = resourceService;
        _policyService = policyService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>List resources owned by the current user.</summary>
    [HttpGet]
    public async Task<IActionResult> ListMyResources(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        // TODO:HOOK:UMA_CURRENT_USER — Phase 8: extract user ID from auth context
        Guid ownerId = Guid.Empty;
        if (Request.Headers.TryGetValue("X-User-Id", out var userIdHeader) &&
            Guid.TryParse(userIdHeader, out Guid parsed))
        {
            ownerId = parsed;
        }

        IReadOnlyList<UmaResource> resources = await _resourceService.ListByOwnerAsync(tenantId, ownerId, ct);
        return Ok(resources.Select(r => new { r.Id, r.Name, r.Scopes }));
    }

    /// <summary>List policies for a resource owned by the current user.</summary>
    [HttpGet("{resourceId:guid}/policies")]
    public async Task<IActionResult> ListPolicies(Guid resourceId, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<UmaPolicy> policies = await _policyService.ListByResourceAsync(tenantId, resourceId, ct);
        return Ok(policies.Select(p => new { p.Id, p.Name, p.Scopes, p.ClaimantConditionsJson }));
    }

    /// <summary>Create a sharing policy for a resource owned by the current user.</summary>
    [HttpPost("{resourceId:guid}/policies")]
    public async Task<IActionResult> CreatePolicy(Guid resourceId, [FromBody] MeUmaPolicyRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // Verify the resource exists
        UmaResource? resource = await _resourceService.GetByIdAsync(tenantId, resourceId, ct);
        if (resource is null) return NotFound();

        UmaPolicy policy = await _policyService.CreateAsync(
            tenantId, resourceId, request.Name, request.Scopes, request.ClaimantConditionsJson, ct);

        return Created($"/api/v1/me/uma/resources/{resourceId}/policies", new { policy.Id, policy.Name, policy.Scopes });
    }
}

/// <summary>Request body for self-service policy creation.</summary>
public sealed record MeUmaPolicyRequest(
    string Name,
    string Scopes,
    string? ClaimantConditionsJson);
