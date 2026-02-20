namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of an audit log integrity verification check.
/// Contains summary statistics and identifies any tampered entries.
/// </summary>
public sealed record LogIntegrityCheckResult
{
    /// <summary>Whether the entire checked chain is valid (no tampered entries found).</summary>
    public required bool IsValid { get; init; }

    /// <summary>Total number of hash chain entries checked.</summary>
    public required int TotalChecked { get; init; }

    /// <summary>Number of entries whose hash matched the expected chain hash.</summary>
    public required int ValidCount { get; init; }

    /// <summary>Number of entries whose hash did not match (indicating tampering).</summary>
    public required int InvalidCount { get; init; }

    /// <summary>IDs of audit log entries that appear to have been tampered with.</summary>
    public required List<Guid> TamperedEntryIds { get; init; }
}
