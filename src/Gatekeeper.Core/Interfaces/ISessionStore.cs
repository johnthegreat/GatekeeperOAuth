using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Session storage abstraction — in-memory, Redis, or DB backends.
/// </summary>
public interface ISessionStore
{
    /// <summary>Retrieves a session by its token.</summary>
    Task<Session?> GetAsync(string sessionToken, CancellationToken ct);

    /// <summary>Creates a new session.</summary>
    Task CreateAsync(Session session, CancellationToken ct);

    /// <summary>Updates an existing session.</summary>
    Task UpdateAsync(Session session, CancellationToken ct);

    /// <summary>Updates the last activity timestamp for a session.</summary>
    Task UpdateLastActivityAsync(string sessionToken, CancellationToken ct);

    /// <summary>Revokes (deactivates) a single session.</summary>
    Task RevokeAsync(string sessionToken, CancellationToken ct);

    /// <summary>Revokes all active sessions for a user.</summary>
    Task RevokeAllForUserAsync(Guid userId, CancellationToken ct);

    /// <summary>Gets all active sessions for a user.</summary>
    Task<IReadOnlyList<Session>> GetActiveSessionsForUserAsync(Guid userId, CancellationToken ct);
}
