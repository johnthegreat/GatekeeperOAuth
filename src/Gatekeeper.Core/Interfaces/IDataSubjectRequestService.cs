using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for managing Data Subject Access Requests (DSARs) in compliance with GDPR
/// Article 15 (access), Article 16 (rectification), and Article 17 (erasure).
/// </summary>
public interface IDataSubjectRequestService
{
    /// <summary>
    /// Creates a new Data Subject Access Request for the specified user.
    /// </summary>
    /// <param name="userId">The ID of the user whose data is subject to the request.</param>
    /// <param name="type">The type of request (Export, Delete, or Rectify).</param>
    /// <param name="notes">Optional notes or reason provided at submission.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The newly created <see cref="DataSubjectRequest"/>.</returns>
    Task<DataSubjectRequest> CreateAsync(Guid userId, DataSubjectRequestType type, string? notes, CancellationToken ct);

    /// <summary>
    /// Retrieves a single DSAR by its unique identifier.
    /// </summary>
    /// <param name="id">The DSAR identifier.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The matching <see cref="DataSubjectRequest"/>, or <c>null</c> if not found.</returns>
    Task<DataSubjectRequest?> GetByIdAsync(Guid id, CancellationToken ct);

    /// <summary>
    /// Returns a paginated list of DSARs, optionally filtered by status.
    /// </summary>
    /// <param name="page">1-based page number.</param>
    /// <param name="pageSize">Number of items per page.</param>
    /// <param name="status">Optional status filter.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A list of <see cref="DataSubjectRequest"/> items for the requested page.</returns>
    Task<List<DataSubjectRequest>> ListAsync(int page, int pageSize, DataSubjectRequestStatus? status, CancellationToken ct);

    /// <summary>
    /// Processes (executes) a DSAR:
    /// <list type="bullet">
    ///   <item><term>Export</term><description>Gathers user profile, consents, and audit log entries into a JSON blob stored in <see cref="DataSubjectRequest.ResponseData"/>.</description></item>
    ///   <item><term>Delete</term><description>Marks the user account as deleted/anonymized.</description></item>
    ///   <item><term>Rectify</term><description>Marks the request as completed (manual rectification workflow).</description></item>
    /// </list>
    /// </summary>
    /// <param name="id">The DSAR identifier.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The updated <see cref="DataSubjectRequest"/> with status set to <see cref="DataSubjectRequestStatus.Completed"/>.</returns>
    Task<DataSubjectRequest> ProcessAsync(Guid id, CancellationToken ct);

    /// <summary>
    /// Updates the processing status of a DSAR (e.g., from Pending to InProgress, or to Rejected).
    /// </summary>
    /// <param name="id">The DSAR identifier.</param>
    /// <param name="status">The new status to apply.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The updated <see cref="DataSubjectRequest"/>.</returns>
    Task<DataSubjectRequest> UpdateStatusAsync(Guid id, DataSubjectRequestStatus status, CancellationToken ct);
}
