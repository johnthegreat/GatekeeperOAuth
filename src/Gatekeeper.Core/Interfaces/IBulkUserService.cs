using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for bulk user export and import operations.
/// Exports never include password hashes or other sensitive credential material.
/// </summary>
public interface IBulkUserService
{
    /// <summary>
    /// Exports users from the current tenant as a streaming response.
    /// The stream contains either CSV (<c>text/csv</c>) or a JSON array
    /// (<c>application/json</c>) depending on <paramref name="format"/>.
    /// Sensitive fields (password hashes, secrets) are never included.
    /// </summary>
    /// <param name="format">
    /// Output format: <c>csv</c> or <c>json</c>. Case-insensitive.
    /// </param>
    /// <param name="cursor">
    /// Opaque pagination cursor returned by a previous call. Pass <see langword="null"/>
    /// to begin from the first page.
    /// </param>
    /// <param name="pageSize">
    /// Maximum number of user records to include in this page (1–1000).
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// A <see cref="Stream"/> containing the serialised user data.
    /// The caller is responsible for disposing the stream.
    /// </returns>
    Task<Stream> ExportUsersAsync(
        string format,
        string? cursor,
        int pageSize,
        CancellationToken ct);

    /// <summary>
    /// Imports users from a CSV or JSON stream.
    /// Validates each row, detects duplicates, and optionally persists new users.
    /// </summary>
    /// <param name="data">
    /// Readable stream containing the import payload (CSV or JSON).
    /// </param>
    /// <param name="format">
    /// Input format: <c>csv</c> or <c>json</c>. Case-insensitive.
    /// </param>
    /// <param name="hashAlgorithm">
    /// Declared hash format of the <c>password_hash</c> column:
    /// <c>argon2id</c>, <c>bcrypt</c>, or <c>plaintext</c>.
    /// When <c>plaintext</c>, the service hashes the value with Argon2id before storage.
    /// Pre-hashed values are stored as-is without re-hashing.
    /// </param>
    /// <param name="dryRun">
    /// When <see langword="true"/>, validation and duplicate detection run in full but
    /// no records are persisted. The returned <see cref="BulkImportResult"/> shows what
    /// would have been imported.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// A <see cref="BulkImportResult"/> containing row counts and per-row error details.
    /// </returns>
    Task<BulkImportResult> ImportUsersAsync(
        Stream data,
        string format,
        string hashAlgorithm,
        bool dryRun,
        CancellationToken ct);

    /// <summary>
    /// Retrieves the status of an asynchronous bulk job by its identifier.
    /// Returns <see langword="null"/> when no job with the given <paramref name="jobId"/> exists.
    /// </summary>
    /// <param name="jobId">The identifier of the bulk job to query.</param>
    /// <param name="ct">Cancellation token.</param>
    Task<BulkJobStatus?> GetJobStatusAsync(Guid jobId, CancellationToken ct);
}
