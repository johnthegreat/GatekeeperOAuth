using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for managing administrator-gated sign-up approval workflows.
/// Submitted requests are held in a pending state until an admin approves or rejects them.
/// </summary>
public interface ISignUpApprovalService
{
    /// <summary>
    /// Submits a new sign-up approval request on behalf of a prospective user.
    /// Publishes a <c>SignUpApprovalSubmitted</c> domain event on success.
    /// </summary>
    /// <param name="email">Email address of the prospective user.</param>
    /// <param name="displayName">Optional display name provided by the user.</param>
    /// <param name="registrationData">Optional JSON blob containing the original registration payload.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The newly created <see cref="SignUpApproval"/> in <c>Pending</c> status.</returns>
    Task<SignUpApproval> SubmitAsync(string email, string? displayName, string? registrationData, CancellationToken ct);

    /// <summary>
    /// Approves a pending sign-up request, updating its status to <c>Approved</c>
    /// and recording the reviewing admin's identity.
    /// Publishes a <c>SignUpApprovalDecided</c> domain event on success.
    /// </summary>
    /// <param name="id">Unique identifier of the approval request.</param>
    /// <param name="reviewerId">Identifier of the admin user performing the approval.</param>
    /// <param name="notes">Optional reviewer notes to store with the decision.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The updated <see cref="SignUpApproval"/> with <c>Approved</c> status.</returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when no approval with <paramref name="id"/> exists, or it is not in <c>Pending</c> status.
    /// </exception>
    Task<SignUpApproval> ApproveAsync(Guid id, Guid reviewerId, string? notes, CancellationToken ct);

    /// <summary>
    /// Rejects a pending sign-up request, updating its status to <c>Rejected</c>
    /// and recording the reviewing admin's identity.
    /// Publishes a <c>SignUpApprovalDecided</c> domain event on success.
    /// </summary>
    /// <param name="id">Unique identifier of the approval request.</param>
    /// <param name="reviewerId">Identifier of the admin user performing the rejection.</param>
    /// <param name="notes">Optional reviewer notes to store with the decision.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The updated <see cref="SignUpApproval"/> with <c>Rejected</c> status.</returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when no approval with <paramref name="id"/> exists, or it is not in <c>Pending</c> status.
    /// </exception>
    Task<SignUpApproval> RejectAsync(Guid id, Guid reviewerId, string? notes, CancellationToken ct);

    /// <summary>
    /// Returns a paginated list of sign-up approval requests, optionally filtered by status.
    /// Results are ordered by <see cref="SignUpApproval.RequestedAt"/> descending (newest first).
    /// </summary>
    /// <param name="status">
    /// When provided, filters results to only approvals with the given status.
    /// Pass <c>null</c> to return approvals regardless of status.
    /// </param>
    /// <param name="page">One-based page number.</param>
    /// <param name="pageSize">Number of items per page.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A list of matching <see cref="SignUpApproval"/> records.</returns>
    Task<List<SignUpApproval>> ListAsync(ApprovalStatus? status, int page, int pageSize, CancellationToken ct);

    /// <summary>
    /// Returns a single approval request by its unique identifier,
    /// or <c>null</c> when no record with the given <paramref name="id"/> exists.
    /// </summary>
    /// <param name="id">Unique identifier of the approval request.</param>
    /// <param name="ct">Cancellation token.</param>
    Task<SignUpApproval?> GetByIdAsync(Guid id, CancellationToken ct);
}
