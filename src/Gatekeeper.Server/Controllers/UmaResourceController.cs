using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// UMA 2.0 Resource Registration API (RFC 8628 / UMA 2.0 §3.2).
/// Protected by PAT (Protection API Token) — resource server must present a valid bearer token.
/// </summary>
[FeatureGate(FeatureGateKeys.Uma)]
[ApiController]
[Route("uma/resource_set")]
public sealed class UmaResourceController : ControllerBase
{
    private readonly IUmaResourceService _resourceService;
    private readonly ITenantProvider _tenantProvider;

    public UmaResourceController(IUmaResourceService resourceService, ITenantProvider tenantProvider)
    {
        _resourceService = resourceService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>Register a new protected resource.</summary>
    [HttpPost]
    public async Task<IActionResult> Create([FromBody] UmaResourceRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        // TODO:HOOK:UMA_PAT_VALIDATION — Phase 8: validate PAT and extract resource server identity
        Guid resourceServerId = request.ResourceServerId;
        Guid ownerId = request.OwnerId;

        UmaResource resource = await _resourceService.CreateAsync(
            tenantId, resourceServerId, ownerId,
            request.Name, request.Type, request.IconUri, request.Description, request.Scopes,
            ct);

        return Created($"/uma/resource_set/{resource.Id}", new UmaResourceResponse(resource));
    }

    /// <summary>List all resource IDs for the authenticated resource server.</summary>
    [HttpGet]
    public async Task<IActionResult> List([FromQuery] Guid resourceServerId, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<UmaResource> resources = await _resourceService.ListByResourceServerAsync(tenantId, resourceServerId, ct);
        return Ok(resources.Select(r => r.Id));
    }

    /// <summary>Get a specific resource by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> Get(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        UmaResource? resource = await _resourceService.GetByIdAsync(tenantId, id, ct);
        if (resource is null) return NotFound();
        return Ok(new UmaResourceResponse(resource));
    }

    /// <summary>Update a resource registration.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(Guid id, [FromBody] UmaResourceRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        UmaResource? resource = await _resourceService.UpdateAsync(
            tenantId, id, request.Name, request.Type, request.IconUri, request.Description, request.Scopes, ct);
        if (resource is null) return NotFound();
        return Ok(new UmaResourceResponse(resource));
    }

    /// <summary>Delete a resource registration.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        bool deleted = await _resourceService.DeleteAsync(tenantId, id, ct);
        if (!deleted) return NotFound();
        return NoContent();
    }
}

/// <summary>Request body for UMA resource registration.</summary>
public sealed record UmaResourceRequest(
    Guid ResourceServerId,
    Guid OwnerId,
    string Name,
    string? Type,
    string? IconUri,
    string? Description,
    string Scopes);

/// <summary>Response for UMA resource registration.</summary>
public sealed record UmaResourceResponse(
    Guid Id,
    Guid ResourceServerId,
    Guid OwnerId,
    string Name,
    string? Type,
    string? IconUri,
    string? Description,
    string Scopes)
{
    public UmaResourceResponse(UmaResource r)
        : this(r.Id, r.ResourceServerId, r.OwnerId, r.Name, r.Type, r.IconUri, r.Description, r.Scopes)
    {
    }
}
