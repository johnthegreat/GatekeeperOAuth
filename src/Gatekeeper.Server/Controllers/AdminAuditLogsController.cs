using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for audit log search, filtering, and retention.
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/audit-logs")]
public sealed class AdminAuditLogsController : ControllerBase
{
    private readonly GatekeeperDbContext _db;

    public AdminAuditLogsController(GatekeeperDbContext db)
    {
        _db = db;
    }

    /// <summary>Searches audit logs with filtering and pagination.</summary>
    [HttpGet]
    public async Task<IActionResult> Search(
        [FromQuery] string? actor,
        [FromQuery] string? action,
        [FromQuery] string? targetType,
        [FromQuery] string? targetId,
        [FromQuery] DateTimeOffset? from,
        [FromQuery] DateTimeOffset? to,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 50,
        CancellationToken ct = default)
    {
        IQueryable<AuditEvent> query = _db.AuditEvents.AsQueryable();

        if (!string.IsNullOrWhiteSpace(actor))
            query = query.Where(e => e.ActorId == actor);

        if (!string.IsNullOrWhiteSpace(action) && Enum.TryParse<EventType>(action, out EventType eventType))
            query = query.Where(e => e.EventType == eventType);

        if (!string.IsNullOrWhiteSpace(targetType))
            query = query.Where(e => e.TargetType == targetType);

        if (!string.IsNullOrWhiteSpace(targetId))
            query = query.Where(e => e.TargetId == targetId);

        if (from.HasValue)
            query = query.Where(e => e.CreatedAt >= from.Value);

        if (to.HasValue)
            query = query.Where(e => e.CreatedAt <= to.Value);

        int totalCount = await query.CountAsync(ct);

        List<AuditEvent> events = await query
            .OrderByDescending(e => e.CreatedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);

        return Ok(new
        {
            total = totalCount,
            page,
            page_size = pageSize,
            items = events.Select(MapToResponse)
        });
    }

    /// <summary>Gets a single audit log entry by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        AuditEvent? evt = await _db.AuditEvents.FirstOrDefaultAsync(e => e.Id == id, ct);
        if (evt is null)
            return NotFound(new
            {
                type = "https://httpstatuses.com/404",
                title = "Not Found",
                status = 404,
                detail = "Audit log entry not found."
            });

        return Ok(MapToResponse(evt));
    }

    /// <summary>Deletes audit logs older than a specified date (retention).</summary>
    [HttpDelete]
    public async Task<IActionResult> PurgeOldEntries(
        [FromQuery] DateTimeOffset olderThan, CancellationToken ct)
    {
        // Use entity tracking approach for InMemory EF Core compatibility
        List<AuditEvent> toDelete = await _db.AuditEvents
            .Where(e => e.CreatedAt < olderThan)
            .ToListAsync(ct);

        int count = toDelete.Count;
        _db.AuditEvents.RemoveRange(toDelete);
        await _db.SaveChangesAsync(ct);

        return Ok(new { deleted_count = count, older_than = olderThan });
    }

    private static object MapToResponse(AuditEvent e) => new
    {
        e.Id,
        e.TenantId,
        EventType = e.EventType.ToString(),
        ActorType = e.ActorType.ToString(),
        e.ActorId,
        e.TargetType,
        e.TargetId,
        e.IpAddress,
        e.UserAgent,
        e.CorrelationId,
        e.Details,
        e.CreatedAt
    };
}
