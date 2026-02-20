using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Store for tracking password history to prevent password reuse.
/// </summary>
public interface IPasswordHistoryStore
{
    /// <summary>Records a password hash in the user's history.</summary>
    Task AddAsync(Guid userId, string passwordHash, CancellationToken ct);

    /// <summary>Gets the most recent password hashes for a user, ordered newest first.</summary>
    Task<IReadOnlyList<PasswordHistory>> GetRecentAsync(Guid userId, int count, CancellationToken ct);

    /// <summary>Checks whether a password hash exists in the user's history within the specified depth.</summary>
    Task<bool> ExistsAsync(Guid userId, string passwordHash, int historyDepth, CancellationToken ct);

    /// <summary>Removes password history entries older than the specified depth for a user.</summary>
    Task PruneAsync(Guid userId, int keepCount, CancellationToken ct);
}
