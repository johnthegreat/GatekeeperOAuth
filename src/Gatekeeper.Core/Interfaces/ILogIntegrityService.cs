using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for maintaining and verifying the integrity of audit log entries
/// using SHA-256 hash chaining. Each log entry's hash includes the previous
/// entry's hash, creating a tamper-evident chain similar to a blockchain.
/// </summary>
public interface ILogIntegrityService
{
    /// <summary>
    /// Computes the chain hash for a given audit log entry.
    /// The hash is SHA-256 of (previous hash + serialized current log entry).
    /// </summary>
    /// <param name="auditLogId">The ID of the audit log entry to compute a hash for.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The computed SHA-256 chain hash as a lowercase hex string.</returns>
    Task<string> ComputeChainHashAsync(Guid auditLogId, CancellationToken ct = default);

    /// <summary>
    /// Verifies the integrity of the audit log hash chain within an optional date range.
    /// Walks the chain and validates each link's hash against its stored value.
    /// </summary>
    /// <param name="from">Optional start date for the verification range (inclusive).</param>
    /// <param name="to">Optional end date for the verification range (inclusive).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The result of the integrity check including counts of valid/invalid entries.</returns>
    Task<LogIntegrityCheckResult> VerifyIntegrityAsync(DateTime? from, DateTime? to, CancellationToken ct = default);

    /// <summary>
    /// Computes and stores the chain hash for a new audit log entry.
    /// This should be called after a new audit event is persisted.
    /// </summary>
    /// <param name="auditLogId">The ID of the newly created audit log entry.</param>
    /// <param name="ct">Cancellation token.</param>
    Task AppendHashAsync(Guid auditLogId, CancellationToken ct = default);
}
