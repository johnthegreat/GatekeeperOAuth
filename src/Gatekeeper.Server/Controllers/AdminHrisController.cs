using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for managing HRIS integrations and triggering syncs.
/// </summary>
[FeatureGate(FeatureGateKeys.Hris)]
[ApiController]
[Route("api/v1/admin/hris")]
public sealed class AdminHrisController : ControllerBase
{
    private readonly IHrisIntegrationService _service;
    private readonly ITenantProvider _tenantProvider;

    public AdminHrisController(
        IHrisIntegrationService service,
        ITenantProvider tenantProvider)
    {
        _service = service;
        _tenantProvider = tenantProvider;
    }

    /// <summary>List all HRIS integrations.</summary>
    [HttpGet]
    public async Task<IActionResult> List(CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        return Ok(await _service.GetConfigsAsync(tenantId, ct));
    }

    /// <summary>Get a specific HRIS integration.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> Get(Guid id, CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var config = await _service.GetConfigAsync(id, tenantId, ct);
        return config is null ? NotFound() : Ok(config);
    }

    /// <summary>Create a new HRIS integration.</summary>
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] HrisIntegrationConfig config,
        CancellationToken ct)
    {
        config.TenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var created = await _service.CreateConfigAsync(config, ct);
        return CreatedAtAction(nameof(Get), new { id = created.Id }, created);
    }

    /// <summary>Update an existing HRIS integration.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(
        Guid id,
        [FromBody] HrisIntegrationConfig config,
        CancellationToken ct)
    {
        config.Id = id;
        config.TenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var updated = await _service.UpdateConfigAsync(config, ct);
        return updated is null ? NotFound() : Ok(updated);
    }

    /// <summary>Delete an HRIS integration.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        return await _service.DeleteConfigAsync(id, tenantId, ct) ? NoContent() : NotFound();
    }

    /// <summary>Trigger a sync for an HRIS integration.</summary>
    [HttpPost("{id:guid}/sync")]
    public async Task<IActionResult> Sync(Guid id, CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var result = await _service.TriggerSyncAsync(id, tenantId, ct);
        return result.Success ? Ok(result) : UnprocessableEntity(result);
    }

    /// <summary>Test connectivity for an HRIS integration.</summary>
    [HttpPost("{id:guid}/test")]
    public async Task<IActionResult> TestConnection(Guid id, CancellationToken ct)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var success = await _service.TestConnectionAsync(id, tenantId, ct);
        return success ? Ok(new { connected = true }) : Ok(new { connected = false });
    }
}
