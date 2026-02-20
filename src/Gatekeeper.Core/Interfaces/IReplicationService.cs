using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for cross-region configuration replication.
/// </summary>
public interface IReplicationService
{
    /// <summary>Publishes a replication event for a configuration change.</summary>
    Task<ReplicationEvent> PublishEventAsync(Guid tenantId, string entityType, string entityId, string changeType, string payload, CancellationToken ct = default);

    /// <summary>Retrieves the replication log for a tenant.</summary>
    Task<List<ReplicationLogEntry>> GetReplicationLogAsync(Guid tenantId, int skip = 0, int take = 50, CancellationToken ct = default);

    /// <summary>Applies a remote replication event locally, resolving conflicts as needed.</summary>
    Task<ReplicationEvent> ApplyEventAsync(ReplicationEvent remoteEvent, CancellationToken ct = default);

    /// <summary>Gets the replication status summary.</summary>
    Task<ReplicationStatusDto> GetStatusAsync(Guid tenantId, CancellationToken ct = default);

    /// <summary>Resolves a conflict manually.</summary>
    Task<ReplicationEvent> ResolveConflictAsync(Guid eventId, string resolution, CancellationToken ct = default);

    /// <summary>Gets all pending (unapplied) events for sync.</summary>
    Task<List<ReplicationEvent>> GetPendingEventsAsync(Guid tenantId, CancellationToken ct = default);
}
