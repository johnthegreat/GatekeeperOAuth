using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages admin impersonation of users (act-as-user).
/// Issues short-lived access tokens with RFC 8693 §4.1 <c>act</c> claims
/// and tracks impersonation sessions for audit and revocation.
/// </summary>
public interface IImpersonationService
{
    /// <summary>
    /// Starts impersonating a user. Returns a short-lived access token
    /// with <c>act</c> and <c>impersonated_by</c> claims per RFC 8693 §4.1.
    /// </summary>
    /// <param name="adminUserId">The administrator performing the impersonation.</param>
    /// <param name="targetUserId">The user being impersonated.</param>
    /// <param name="clientId">The OAuth client context for the impersonation token.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The impersonation result containing the access token and session metadata.</returns>
    Task<ImpersonationResult> StartImpersonationAsync(
        Guid adminUserId,
        Guid targetUserId,
        string clientId,
        CancellationToken ct = default);

    /// <summary>
    /// Revokes an active impersonation session, marking it inactive and
    /// revoking the associated access token.
    /// </summary>
    /// <param name="impersonationSessionId">The ID of the impersonation session to revoke.</param>
    /// <param name="ct">Cancellation token.</param>
    Task RevokeImpersonationAsync(Guid impersonationSessionId, CancellationToken ct = default);

    /// <summary>
    /// Gets all currently active impersonation sessions.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A read-only list of active impersonation sessions.</returns>
    Task<IReadOnlyList<ImpersonationSession>> GetActiveSessionsAsync(CancellationToken ct = default);

    /// <summary>
    /// Gets impersonation session history (active and ended) with pagination.
    /// </summary>
    /// <param name="limit">Maximum number of sessions to return.</param>
    /// <param name="offset">Number of sessions to skip.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A read-only list of impersonation sessions.</returns>
    Task<IReadOnlyList<ImpersonationSession>> GetSessionHistoryAsync(
        int limit,
        int offset,
        CancellationToken ct = default);
}
