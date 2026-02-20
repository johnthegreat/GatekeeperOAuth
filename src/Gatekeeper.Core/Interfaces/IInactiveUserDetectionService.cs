using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Detects users who have not logged in within a configurable threshold period.
/// Supports pagination for admin dashboard reporting.
/// </summary>
public interface IInactiveUserDetectionService
{
    /// <summary>
    /// Returns a paginated list of users whose last login is older than
    /// <paramref name="thresholdDays"/> days, or who have never logged in.
    /// </summary>
    /// <param name="thresholdDays">Number of days of inactivity to qualify a user as inactive.</param>
    /// <param name="page">One-based page number.</param>
    /// <param name="pageSize">Maximum number of records per page.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A list of inactive <see cref="User"/> entities.</returns>
    Task<List<User>> GetInactiveUsersAsync(int thresholdDays, int page, int pageSize, CancellationToken ct);

    /// <summary>
    /// Returns the total count of users whose last login is older than
    /// <paramref name="thresholdDays"/> days, or who have never logged in.
    /// </summary>
    /// <param name="thresholdDays">Number of days of inactivity to qualify a user as inactive.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The total number of inactive users.</returns>
    Task<int> CountInactiveUsersAsync(int thresholdDays, CancellationToken ct);
}
