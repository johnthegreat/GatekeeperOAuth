namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Summarises the outcome of a bulk user import operation, including per-row errors.
/// Returned for both dry-run and live import executions.
/// </summary>
/// <param name="TotalRows">Total number of rows parsed from the import source.</param>
/// <param name="SuccessCount">Number of rows that were (or would be) imported successfully.</param>
/// <param name="FailureCount">Number of rows that failed validation or processing.</param>
/// <param name="Errors">Ordered collection of per-row error details.</param>
/// <param name="IsDryRun">
/// <see langword="true"/> when no data was persisted; the result shows what would have happened.
/// </param>
/// <param name="JobId">
/// Optional identifier for an asynchronous background job. <see langword="null"/> for
/// synchronous imports.
/// </param>
public sealed record BulkImportResult(
    int TotalRows,
    int SuccessCount,
    int FailureCount,
    IReadOnlyList<BulkImportRowError> Errors,
    bool IsDryRun,
    Guid? JobId
);
