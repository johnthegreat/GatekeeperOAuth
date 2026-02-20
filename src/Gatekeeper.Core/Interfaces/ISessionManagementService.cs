using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for advanced session management including listing, revocation,
/// concurrent session limits, and sliding expiry.
/// </summary>
public interface ISessionManagementService
{
    /// <summary>Lists active sessions for a user.</summary>
    Task<IReadOnlyList<Session>> ListUserSessionsAsync(Guid userId, CancellationToken ct);

    /// <summary>Revokes a single session by its identifier.</summary>
    Task RevokeSessionAsync(Guid sessionId, CancellationToken ct);

    /// <summary>Revokes all sessions for a user.</summary>
    Task RevokeAllUserSessionsAsync(Guid userId, CancellationToken ct);

    /// <summary>Revokes all sessions for a user except the specified session.</summary>
    Task RevokeOtherSessionsAsync(Guid userId, Guid currentSessionId, CancellationToken ct);

    /// <summary>Enforces concurrent session limits for a user, evicting oldest sessions if exceeded.</summary>
    Task EnforceConcurrentSessionLimitAsync(Guid userId, int maxSessions, CancellationToken ct);

    /// <summary>Extends a session's expiry using its sliding expiration window.</summary>
    Task ExtendSlidingExpiryAsync(Guid sessionId, CancellationToken ct);

    /// <summary>Gets a session by its identifier.</summary>
    Task<Session?> GetSessionAsync(Guid sessionId, CancellationToken ct);

    /// <summary>Gets the count of active sessions for a user.</summary>
    Task<int> GetActiveSessionCountAsync(Guid userId, CancellationToken ct);
}
