namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// DTO for replication status summary.
/// </summary>
public sealed record ReplicationStatusDto(
    string CurrentRegion,
    ConflictResolutionStrategy Strategy,
    int PendingEvents,
    int ConflictCount,
    DateTimeOffset? LastSyncAt,
    List<string> KnownRegions);
