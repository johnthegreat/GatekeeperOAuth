using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Sessions;

/// <summary>
/// EF Core-backed session store.
/// Stores session tokens as SHA-256 hashes — callers are responsible
/// for hashing before passing to this store.
/// </summary>
public sealed class DatabaseSessionStore : ISessionStore
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<DatabaseSessionStore> _logger;

    public DatabaseSessionStore(GatekeeperDbContext db, ILogger<DatabaseSessionStore> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<Session?> GetAsync(string sessionToken, CancellationToken ct)
    {
        return await _db.Sessions
            .FirstOrDefaultAsync(s => s.SessionToken == sessionToken, ct);
    }

    /// <inheritdoc />
    public async Task CreateAsync(Session session, CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        session.CreatedAt = now;
        session.LastActivityAt = now;
        session.IsActive = true;

        _db.Sessions.Add(session);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Created session {SessionId} for user {UserId} (persistent={IsPersistent}, sliding={SlidingMinutes})",
            session.Id, session.UserId, session.IsPersistent, session.SlidingExpirationMinutes);
    }

    /// <inheritdoc />
    public async Task UpdateAsync(Session session, CancellationToken ct)
    {
        _db.Sessions.Update(session);
        await _db.SaveChangesAsync(ct);

        _logger.LogDebug("Updated session {SessionId} for user {UserId}", session.Id, session.UserId);
    }

    /// <inheritdoc />
    public async Task UpdateLastActivityAsync(string sessionToken, CancellationToken ct)
    {
        var sessions = await _db.Sessions
            .Where(s => s.SessionToken == sessionToken && s.IsActive)
            .ToListAsync(ct);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        foreach (var session in sessions)
        {
            session.LastActivityAt = now;

            // Extend expiry if session has a sliding window configured
            if (session.SlidingExpirationMinutes.HasValue && session.SlidingExpirationMinutes.Value > 0)
            {
                DateTimeOffset newExpiry = now.AddMinutes(session.SlidingExpirationMinutes.Value);
                session.ExpiresAt = newExpiry;
            }
        }

        int updated = await _db.SaveChangesAsync(ct);

        if (updated == 0)
            _logger.LogDebug("No active session found for activity update");
    }

    /// <inheritdoc />
    public async Task RevokeAsync(string sessionToken, CancellationToken ct)
    {
        var sessions = await _db.Sessions
            .Where(s => s.SessionToken == sessionToken && s.IsActive)
            .ToListAsync(ct);

        foreach (var session in sessions)
            session.IsActive = false;

        int updated = await _db.SaveChangesAsync(ct);

        if (updated > 0)
            _logger.LogInformation("Revoked session by token");
    }

    /// <inheritdoc />
    public async Task RevokeAllForUserAsync(Guid userId, CancellationToken ct)
    {
        var sessions = await _db.Sessions
            .Where(s => s.UserId == userId && s.IsActive)
            .ToListAsync(ct);

        foreach (var session in sessions)
            session.IsActive = false;

        int updated = await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Revoked {Count} sessions for user {UserId}", updated, userId);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Session>> GetActiveSessionsForUserAsync(
        Guid userId, CancellationToken ct)
    {
        return await _db.Sessions
            .Where(s => s.UserId == userId && s.IsActive && s.ExpiresAt > DateTimeOffset.UtcNow)
            .OrderByDescending(s => s.LastActivityAt)
            .ToListAsync(ct);
    }
}
