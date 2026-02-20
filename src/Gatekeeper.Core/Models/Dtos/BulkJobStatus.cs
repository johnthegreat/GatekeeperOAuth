namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Status snapshot for an asynchronous bulk import or export job.
/// Used to poll progress for long-running background operations.
/// </summary>
/// <param name="JobId">Unique identifier for the bulk job.</param>
/// <param name="Status">
/// Current lifecycle state: <c>pending</c>, <c>processing</c>, <c>completed</c>, or <c>failed</c>.
/// </param>
/// <param name="TotalRows">
/// Total number of rows to process. <see langword="null"/> if not yet determined.
/// </param>
/// <param name="ProcessedRows">
/// Number of rows processed so far. <see langword="null"/> if processing has not begun.
/// </param>
/// <param name="StartedAt">Timestamp when the job was enqueued or started.</param>
/// <param name="CompletedAt">
/// Timestamp when the job reached a terminal state (<c>completed</c> or <c>failed</c>).
/// <see langword="null"/> while still in progress.
/// </param>
public sealed record BulkJobStatus(
    Guid JobId,
    string Status,
    int? TotalRows,
    int? ProcessedRows,
    DateTime StartedAt,
    DateTime? CompletedAt
);
