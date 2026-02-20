namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration for cross-region replication.
/// </summary>
public sealed class ReplicationOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "GATEKEEPER:Replication";

    /// <summary>Whether replication is enabled.</summary>
    public bool Enabled { get; set; }

    /// <summary>Current region identifier.</summary>
    public string CurrentRegion { get; set; } = "primary";

    /// <summary>Conflict resolution strategy.</summary>
    public string ConflictStrategy { get; set; } = "LastWriterWins";

    /// <summary>Sync interval in seconds.</summary>
    public int SyncIntervalSeconds { get; set; } = 30;

    /// <summary>Known peer region URLs for replication.</summary>
    public List<string> PeerRegions { get; set; } = [];

    /// <summary>Maximum number of events to sync per batch.</summary>
    public int BatchSize { get; set; } = 100;
}
