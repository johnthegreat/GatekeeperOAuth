namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Describes a per-row validation or processing error encountered during a bulk user import.
/// </summary>
/// <param name="RowNumber">The 1-based row index in the import file where the error occurred.</param>
/// <param name="Field">The field name that caused the error (e.g., "email", "username").</param>
/// <param name="Error">A human-readable description of the error.</param>
public sealed record BulkImportRowError(
    int RowNumber,
    string Field,
    string Error
);
