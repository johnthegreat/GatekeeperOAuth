using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for threat intelligence management.
/// </summary>
[FeatureGate(FeatureGateKeys.ThreatIntel)]
[ApiController]
[Route("api/v1/admin/threat-intel")]
public sealed class AdminThreatIntelController : ControllerBase
{
    private readonly IThreatIntelService _threatIntelService;
    private readonly ITenantProvider _tenantProvider;

    public AdminThreatIntelController(
        IThreatIntelService threatIntelService,
        ITenantProvider tenantProvider)
    {
        _threatIntelService = threatIntelService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>Gets the threat intel summary dashboard.</summary>
    [HttpGet("summary")]
    public async Task<IActionResult> GetSummary(CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var summary = await _threatIntelService.GetSummaryAsync(tenantId, ct);
        return Ok(summary);
    }

    /// <summary>Checks an IP address against threat intel.</summary>
    [HttpGet("check/{ipAddress}")]
    public async Task<IActionResult> CheckIp(string ipAddress, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var result = await _threatIntelService.CheckIpAsync(ipAddress, tenantId, ct);
        return Ok(result);
    }

    /// <summary>Detects credential stuffing for an IP.</summary>
    [HttpGet("credential-stuffing/{ipAddress}")]
    public async Task<IActionResult> DetectCredentialStuffing(string ipAddress, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var result = await _threatIntelService.DetectCredentialStuffingAsync(ipAddress, tenantId, ct);
        return Ok(result);
    }

    /// <summary>Gets the blocklist.</summary>
    [HttpGet("blocklist")]
    public async Task<IActionResult> GetBlocklist(CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var blocklist = await _threatIntelService.GetBlocklistAsync(tenantId, ct);
        return Ok(blocklist);
    }

    /// <summary>Adds or updates a threat intel entry.</summary>
    [HttpPost("entries")]
    public async Task<IActionResult> UpsertEntry([FromBody] ThreatIntelEntry entry, CancellationToken ct = default)
    {
        entry.TenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var result = await _threatIntelService.UpsertEntryAsync(entry, ct);
        return Ok(result);
    }

    /// <summary>Removes a threat intel entry.</summary>
    [HttpDelete("entries/{entryId:guid}")]
    public async Task<IActionResult> RemoveEntry(Guid entryId, CancellationToken ct = default)
    {
        var removed = await _threatIntelService.RemoveEntryAsync(entryId, ct);
        if (!removed)
            return NotFound(new ProblemDetails { Status = 404, Title = "Not Found", Detail = $"Entry {entryId} not found" });
        return NoContent();
    }

    /// <summary>Refreshes threat intel from external feeds.</summary>
    [HttpPost("refresh")]
    public async Task<IActionResult> RefreshFeeds(CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var count = await _threatIntelService.RefreshFeedsAsync(tenantId, ct);
        return Ok(new { entriesUpdated = count });
    }

    /// <summary>Gets entries by indicator type.</summary>
    [HttpGet("entries/{indicatorType}")]
    public async Task<IActionResult> GetByType(string indicatorType, [FromQuery] int skip = 0, [FromQuery] int take = 50, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var entries = await _threatIntelService.GetEntriesByTypeAsync(tenantId, indicatorType, skip, take, ct);
        return Ok(entries);
    }
}
