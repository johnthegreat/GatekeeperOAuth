using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for managing cross-region replication.
/// </summary>
[FeatureGate(FeatureGateKeys.Replication)]
[ApiController]
[Route("api/v1/admin/replication")]
public sealed class AdminReplicationController : ControllerBase
{
    private readonly IReplicationService _replicationService;
    private readonly ITenantProvider _tenantProvider;

    public AdminReplicationController(
        IReplicationService replicationService,
        ITenantProvider tenantProvider)
    {
        _replicationService = replicationService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>Gets the replication log.</summary>
    [HttpGet("log")]
    public async Task<IActionResult> GetLog([FromQuery] int skip = 0, [FromQuery] int take = 50, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var log = await _replicationService.GetReplicationLogAsync(tenantId, skip, take, ct);
        return Ok(log);
    }

    /// <summary>Gets replication status.</summary>
    [HttpGet("status")]
    public async Task<IActionResult> GetStatus(CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var status = await _replicationService.GetStatusAsync(tenantId, ct);
        return Ok(status);
    }

    /// <summary>Publishes a replication event.</summary>
    [HttpPost("events")]
    public async Task<IActionResult> PublishEvent([FromBody] PublishReplicationEventRequest request, CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var evt = await _replicationService.PublishEventAsync(
            tenantId, request.EntityType, request.EntityId, request.ChangeType, request.Payload, ct);
        return Created($"api/v1/admin/replication/events/{evt.Id}", evt);
    }

    /// <summary>Applies a remote replication event.</summary>
    [HttpPost("apply")]
    public async Task<IActionResult> ApplyEvent([FromBody] ReplicationEvent remoteEvent, CancellationToken ct = default)
    {
        var result = await _replicationService.ApplyEventAsync(remoteEvent, ct);
        return Ok(result);
    }

    /// <summary>Resolves a replication conflict.</summary>
    [HttpPost("conflicts/{eventId:guid}/resolve")]
    public async Task<IActionResult> ResolveConflict(Guid eventId, [FromBody] ResolveConflictRequest request, CancellationToken ct = default)
    {
        try
        {
            var result = await _replicationService.ResolveConflictAsync(eventId, request.Resolution, ct);
            return Ok(result);
        }
        catch (System.Collections.Generic.KeyNotFoundException)
        {
            return NotFound(new ProblemDetails
            {
                Status = 404,
                Title = "Not Found",
                Detail = $"Replication event {eventId} not found"
            });
        }
    }

    /// <summary>Gets pending events for sync.</summary>
    [HttpGet("pending")]
    public async Task<IActionResult> GetPending(CancellationToken ct = default)
    {
        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var events = await _replicationService.GetPendingEventsAsync(tenantId, ct);
        return Ok(events);
    }
}

/// <summary>Request to publish a replication event.</summary>
public sealed record PublishReplicationEventRequest(string EntityType, string EntityId, string ChangeType, string Payload);

/// <summary>Request to resolve a replication conflict.</summary>
public sealed record ResolveConflictRequest(string Resolution);
