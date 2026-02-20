namespace Gatekeeper.Core.Models;

/// <summary>
/// Stores a SHA-256 chain hash for an audit log entry, forming a tamper-evident hash chain.
/// Each entry's <see cref="ChainHash"/> is computed from the <see cref="PreviousHash"/>
/// concatenated with the serialized audit log entry data.
/// </summary>
public sealed class AuditLogHash
{
    /// <summary>Unique identifier for this hash record.</summary>
    public Guid Id { get; set; }

    /// <summary>The ID of the associated audit log entry.</summary>
    public Guid AuditLogId { get; set; }

    /// <summary>
    /// The SHA-256 chain hash (lowercase hex).
    /// Computed as SHA-256(PreviousHash + SerializedAuditLogEntry).
    /// </summary>
    public string ChainHash { get; set; } = string.Empty;

    /// <summary>
    /// The chain hash of the previous entry in the chain.
    /// Empty string for the first entry in the chain.
    /// </summary>
    public string PreviousHash { get; set; } = string.Empty;

    /// <summary>Timestamp when this hash was computed and stored.</summary>
    public DateTimeOffset CreatedAt { get; set; }
}
