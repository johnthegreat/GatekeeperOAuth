using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Tracks password history to prevent password reuse.
/// </summary>
public sealed class PasswordHistoryStore : IPasswordHistoryStore
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<PasswordHistoryStore> _logger;

    public PasswordHistoryStore(
        GatekeeperDbContext db,
        ILogger<PasswordHistoryStore> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task AddAsync(Guid userId, string passwordHash, CancellationToken ct)
    {
        var entry = new PasswordHistory
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            PasswordHash = passwordHash,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.PasswordHistories.Add(entry);
        await _db.SaveChangesAsync(ct);

        _logger.LogDebug("Added password history entry for user {UserId}", userId);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<PasswordHistory>> GetRecentAsync(Guid userId, int count, CancellationToken ct)
    {
        return await _db.PasswordHistories
            .Where(ph => ph.UserId == userId)
            .OrderByDescending(ph => ph.CreatedAt)
            .Take(count)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<bool> ExistsAsync(Guid userId, string passwordHash, int historyDepth, CancellationToken ct)
    {
        List<string> recentHashes = await _db.PasswordHistories
            .Where(ph => ph.UserId == userId)
            .OrderByDescending(ph => ph.CreatedAt)
            .Take(historyDepth)
            .Select(ph => ph.PasswordHash)
            .ToListAsync(ct);

        return recentHashes.Contains(passwordHash);
    }

    /// <inheritdoc />
    public async Task PruneAsync(Guid userId, int keepCount, CancellationToken ct)
    {
        List<PasswordHistory> allEntries = await _db.PasswordHistories
            .Where(ph => ph.UserId == userId)
            .OrderByDescending(ph => ph.CreatedAt)
            .ToListAsync(ct);

        if (allEntries.Count <= keepCount)
            return;

        List<PasswordHistory> toRemove = allEntries.Skip(keepCount).ToList();
        _db.PasswordHistories.RemoveRange(toRemove);
        await _db.SaveChangesAsync(ct);

        _logger.LogDebug("Pruned {Count} password history entries for user {UserId}", toRemove.Count, userId);
    }
}
