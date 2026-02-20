namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a configuration change event for cross-region replication.
/// Captures entity mutations for replay in other regions.
/// </summary>
public sealed class ReplicationEvent
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this event belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Type of entity that changed (e.g., "Client", "User", "Role").</summary>
    public string EntityType { get; set; } = string.Empty;

    /// <summary>ID of the entity that changed.</summary>
    public string EntityId { get; set; } = string.Empty;

    /// <summary>Type of change: Created, Updated, Deleted.</summary>
    public string ChangeType { get; set; } = string.Empty;

    /// <summary>Serialized JSON payload of the entity state.</summary>
    public string Payload { get; set; } = string.Empty;

    /// <summary>Region where this event originated.</summary>
    public string SourceRegion { get; set; } = string.Empty;

    /// <summary>Vector clock or version number for conflict resolution.</summary>
    public long Version { get; set; }

    /// <summary>When this event occurred.</summary>
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>Whether this event has been applied in the local region.</summary>
    public bool IsApplied { get; set; }

    /// <summary>Whether a conflict was detected during replication.</summary>
    public bool HasConflict { get; set; }

    /// <summary>Resolution details if a conflict was detected.</summary>
    public string? ConflictResolution { get; set; }
}
