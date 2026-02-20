namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// DTO for replication log entries returned by the admin API.
/// </summary>
public sealed record ReplicationLogEntry(
    Guid Id,
    Guid TenantId,
    string EntityType,
    string EntityId,
    string ChangeType,
    string SourceRegion,
    long Version,
    DateTimeOffset Timestamp,
    bool IsApplied,
    bool HasConflict,
    string? ConflictResolution);
