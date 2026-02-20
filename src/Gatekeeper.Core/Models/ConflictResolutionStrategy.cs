namespace Gatekeeper.Core.Models;

/// <summary>
/// Strategy for resolving cross-region replication conflicts.
/// </summary>
public enum ConflictResolutionStrategy
{
    /// <summary>Last writer wins based on timestamp.</summary>
    LastWriterWins,

    /// <summary>Use vector clocks for causal ordering.</summary>
    VectorClock,

    /// <summary>Require manual resolution.</summary>
    Manual
}
