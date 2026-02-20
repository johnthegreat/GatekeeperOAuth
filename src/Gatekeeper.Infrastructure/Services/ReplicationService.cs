using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Configuration;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Implementation of cross-region configuration replication with conflict resolution.
/// </summary>
public sealed class ReplicationService : IReplicationService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ReplicationOptions _options;
    private readonly ILogger<ReplicationService> _logger;

    public ReplicationService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        IOptions<ReplicationOptions> options,
        ILogger<ReplicationService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _options = options.Value;
        _logger = logger;
    }

    public async Task<ReplicationEvent> PublishEventAsync(Guid tenantId, string entityType, string entityId, string changeType, string payload, CancellationToken ct = default)
    {
        // Get the next version for this entity
        var maxVersion = await _db.Set<ReplicationEvent>()
            .Where(e => e.EntityType == entityType && e.EntityId == entityId)
            .MaxAsync(e => (long?)e.Version, ct) ?? 0;

        var replicationEvent = new ReplicationEvent
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            EntityType = entityType,
            EntityId = entityId,
            ChangeType = changeType,
            Payload = payload,
            SourceRegion = _options.CurrentRegion,
            Version = maxVersion + 1,
            Timestamp = DateTimeOffset.UtcNow,
            IsApplied = true // Applied locally immediately
        };

        _db.Set<ReplicationEvent>().Add(replicationEvent);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ReplicationEventPublished,
            tenantId,
            ActorType.System,
            null,
            entityType,
            entityId,
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["region"] = _options.CurrentRegion,
                ["changeType"] = changeType,
                ["version"] = maxVersion + 1
            }), ct);

        _logger.LogInformation("Published replication event {EventId} for {EntityType}/{EntityId} v{Version}",
            replicationEvent.Id, entityType, entityId, replicationEvent.Version);

        return replicationEvent;
    }

    public async Task<List<ReplicationLogEntry>> GetReplicationLogAsync(Guid tenantId, int skip = 0, int take = 50, CancellationToken ct = default)
    {
        return await _db.Set<ReplicationEvent>()
            .Where(e => e.TenantId == tenantId)
            .OrderByDescending(e => e.Timestamp)
            .Skip(skip)
            .Take(take)
            .Select(e => new ReplicationLogEntry(
                e.Id, e.TenantId, e.EntityType, e.EntityId, e.ChangeType,
                e.SourceRegion, e.Version, e.Timestamp, e.IsApplied,
                e.HasConflict, e.ConflictResolution))
            .ToListAsync(ct);
    }

    public async Task<ReplicationEvent> ApplyEventAsync(ReplicationEvent remoteEvent, CancellationToken ct = default)
    {
        // Check for conflicts: same entity with same or higher version from different region
        var localEvent = await _db.Set<ReplicationEvent>()
            .Where(e => e.EntityType == remoteEvent.EntityType
                     && e.EntityId == remoteEvent.EntityId
                     && e.Version == remoteEvent.Version
                     && e.SourceRegion != remoteEvent.SourceRegion)
            .FirstOrDefaultAsync(ct);

        if (localEvent is not null)
        {
            // Conflict detected
            remoteEvent.HasConflict = true;
            var strategy = Enum.TryParse<ConflictResolutionStrategy>(_options.ConflictStrategy, true, out var s)
                ? s : ConflictResolutionStrategy.LastWriterWins;

            switch (strategy)
            {
                case ConflictResolutionStrategy.LastWriterWins:
                    if (remoteEvent.Timestamp > localEvent.Timestamp)
                    {
                        remoteEvent.IsApplied = true;
                        remoteEvent.ConflictResolution = $"LWW: Remote ({remoteEvent.SourceRegion}) wins over local ({localEvent.SourceRegion})";
                        localEvent.IsApplied = false;
                        localEvent.HasConflict = true;
                        localEvent.ConflictResolution = $"LWW: Superseded by {remoteEvent.SourceRegion}";
                    }
                    else
                    {
                        remoteEvent.IsApplied = false;
                        remoteEvent.ConflictResolution = $"LWW: Local ({localEvent.SourceRegion}) wins over remote ({remoteEvent.SourceRegion})";
                    }
                    break;

                case ConflictResolutionStrategy.VectorClock:
                    // Simplified vector clock: higher version wins, then timestamp breaks ties
                    if (remoteEvent.Version > localEvent.Version ||
                        (remoteEvent.Version == localEvent.Version && remoteEvent.Timestamp > localEvent.Timestamp))
                    {
                        remoteEvent.IsApplied = true;
                        remoteEvent.ConflictResolution = $"VectorClock: Remote v{remoteEvent.Version} wins";
                        localEvent.IsApplied = false;
                        localEvent.HasConflict = true;
                        localEvent.ConflictResolution = $"VectorClock: Superseded by v{remoteEvent.Version}";
                    }
                    else
                    {
                        remoteEvent.IsApplied = false;
                        remoteEvent.ConflictResolution = $"VectorClock: Local v{localEvent.Version} wins";
                    }
                    break;

                case ConflictResolutionStrategy.Manual:
                    remoteEvent.IsApplied = false;
                    remoteEvent.ConflictResolution = "Manual resolution required";
                    break;
            }

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.ReplicationConflictResolved,
                remoteEvent.TenantId,
                ActorType.System,
                null,
                remoteEvent.EntityType,
                remoteEvent.EntityId,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object>
                {
                    ["strategy"] = strategy.ToString(),
                    ["sourceRegion"] = remoteEvent.SourceRegion,
                    ["localRegion"] = localEvent.SourceRegion,
                    ["applied"] = remoteEvent.IsApplied
                }), ct);
        }
        else
        {
            remoteEvent.IsApplied = true;
        }

        // Ensure the remote event gets a new ID if it conflicts with existing
        remoteEvent.Id = Guid.NewGuid();
        _db.Set<ReplicationEvent>().Add(remoteEvent);
        await _db.SaveChangesAsync(ct);

        return remoteEvent;
    }

    public async Task<ReplicationStatusDto> GetStatusAsync(Guid tenantId, CancellationToken ct = default)
    {
        var pendingCount = await _db.Set<ReplicationEvent>()
            .CountAsync(e => e.TenantId == tenantId && !e.IsApplied, ct);

        var conflictCount = await _db.Set<ReplicationEvent>()
            .CountAsync(e => e.TenantId == tenantId && e.HasConflict, ct);

        var lastSync = await _db.Set<ReplicationEvent>()
            .Where(e => e.TenantId == tenantId && e.IsApplied)
            .OrderByDescending(e => e.Timestamp)
            .Select(e => (DateTimeOffset?)e.Timestamp)
            .FirstOrDefaultAsync(ct);

        var knownRegions = await _db.Set<ReplicationEvent>()
            .Where(e => e.TenantId == tenantId)
            .Select(e => e.SourceRegion)
            .Distinct()
            .ToListAsync(ct);

        if (!knownRegions.Contains(_options.CurrentRegion))
            knownRegions.Add(_options.CurrentRegion);

        var strategy = Enum.TryParse<ConflictResolutionStrategy>(_options.ConflictStrategy, true, out var s)
            ? s : ConflictResolutionStrategy.LastWriterWins;

        return new ReplicationStatusDto(
            _options.CurrentRegion,
            strategy,
            pendingCount,
            conflictCount,
            lastSync,
            knownRegions);
    }

    public async Task<ReplicationEvent> ResolveConflictAsync(Guid eventId, string resolution, CancellationToken ct = default)
    {
        var evt = await _db.Set<ReplicationEvent>()
            .FirstOrDefaultAsync(e => e.Id == eventId, ct)
            ?? throw new KeyNotFoundException($"Replication event {eventId} not found");

        evt.ConflictResolution = resolution;
        evt.IsApplied = true;
        evt.HasConflict = false;
        await _db.SaveChangesAsync(ct);

        return evt;
    }

    public async Task<List<ReplicationEvent>> GetPendingEventsAsync(Guid tenantId, CancellationToken ct = default)
    {
        return await _db.Set<ReplicationEvent>()
            .Where(e => e.TenantId == tenantId && !e.IsApplied && !e.HasConflict)
            .OrderBy(e => e.Version)
            .Take(_options.BatchSize)
            .ToListAsync(ct);
    }
}
