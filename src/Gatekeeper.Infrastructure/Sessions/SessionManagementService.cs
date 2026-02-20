using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Sessions;

/// <summary>
/// Advanced session management: listing, revocation, concurrent limits, sliding expiry.
/// </summary>
public sealed class SessionManagementService : ISessionManagementService
{
    private readonly GatekeeperDbContext _db;
    private readonly ISessionStore _sessionStore;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<SessionManagementService> _logger;

    public SessionManagementService(
        GatekeeperDbContext db,
        ISessionStore sessionStore,
        IEventPublisher eventPublisher,
        ILogger<SessionManagementService> logger)
    {
        _db = db;
        _sessionStore = sessionStore;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Session>> ListUserSessionsAsync(Guid userId, CancellationToken ct)
    {
        return await _sessionStore.GetActiveSessionsForUserAsync(userId, ct);
    }

    /// <inheritdoc />
    public async Task<Session?> GetSessionAsync(Guid sessionId, CancellationToken ct)
    {
        return await _db.Sessions.FirstOrDefaultAsync(s => s.Id == sessionId, ct);
    }

    /// <inheritdoc />
    public async Task RevokeSessionAsync(Guid sessionId, CancellationToken ct)
    {
        Session? session = await _db.Sessions
            .FirstOrDefaultAsync(s => s.Id == sessionId && s.IsActive, ct);

        if (session is null)
            return;

        session.IsActive = false;
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.SessionDestroyed,
            session.TenantId,
            ActorType.System,
            null,
            "Session",
            sessionId.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["user_id"] = session.UserId.ToString(),
                ["reason"] = "single_revocation"
            }), ct);

        _logger.LogInformation("Revoked session {SessionId} for user {UserId}", sessionId, session.UserId);
    }

    /// <inheritdoc />
    public async Task RevokeAllUserSessionsAsync(Guid userId, CancellationToken ct)
    {
        var sessions = await _db.Sessions
            .Where(s => s.UserId == userId && s.IsActive)
            .ToListAsync(ct);

        foreach (var session in sessions)
            session.IsActive = false;

        int revoked = await _db.SaveChangesAsync(ct);

        if (revoked > 0)
        {
            Session first = sessions[0];
            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.SessionDestroyed,
                first.TenantId,
                ActorType.System,
                null,
                "Session",
                null,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object>
                {
                    ["user_id"] = userId.ToString(),
                    ["reason"] = "revoke_all",
                    ["count"] = revoked
                }), ct);
        }

        _logger.LogInformation("Revoked {Count} sessions for user {UserId}", revoked, userId);
    }

    /// <inheritdoc />
    public async Task RevokeOtherSessionsAsync(Guid userId, Guid currentSessionId, CancellationToken ct)
    {
        var sessions = await _db.Sessions
            .Where(s => s.UserId == userId && s.IsActive && s.Id != currentSessionId)
            .ToListAsync(ct);

        foreach (var session in sessions)
            session.IsActive = false;

        int revoked = await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Revoked {Count} other sessions for user {UserId} (kept {CurrentSessionId})",
            revoked, userId, currentSessionId);
    }

    /// <inheritdoc />
    public async Task EnforceConcurrentSessionLimitAsync(Guid userId, int maxSessions, CancellationToken ct)
    {
        var activeSessions = await _db.Sessions
            .Where(s => s.UserId == userId && s.IsActive && s.ExpiresAt > DateTimeOffset.UtcNow)
            .OrderByDescending(s => s.LastActivityAt)
            .ToListAsync(ct);

        if (activeSessions.Count <= maxSessions)
            return;

        // Evict oldest sessions (those beyond the limit, ordered by last activity)
        var sessionsToEvict = activeSessions.Skip(maxSessions).ToList();

        foreach (var session in sessionsToEvict)
            session.IsActive = false;

        int evicted = await _db.SaveChangesAsync(ct);

        if (evicted > 0)
        {
            Session first = activeSessions[0];
            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.ConcurrentSessionLimitReached,
                first.TenantId,
                ActorType.System,
                null,
                "Session",
                null,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object>
                {
                    ["user_id"] = userId.ToString(),
                    ["max_sessions"] = maxSessions,
                    ["evicted_count"] = evicted
                }), ct);
        }

        _logger.LogInformation(
            "Enforced session limit ({MaxSessions}) for user {UserId}: evicted {EvictedCount} sessions",
            maxSessions, userId, evicted);
    }

    /// <inheritdoc />
    public async Task ExtendSlidingExpiryAsync(Guid sessionId, CancellationToken ct)
    {
        Session? session = await _db.Sessions
            .FirstOrDefaultAsync(s => s.Id == sessionId && s.IsActive, ct);

        if (session is null)
            return;

        if (!session.SlidingExpirationMinutes.HasValue || session.SlidingExpirationMinutes.Value <= 0)
            return;

        DateTimeOffset now = DateTimeOffset.UtcNow;
        session.LastActivityAt = now;
        session.ExpiresAt = now.AddMinutes(session.SlidingExpirationMinutes.Value);

        await _db.SaveChangesAsync(ct);

        _logger.LogDebug(
            "Extended sliding expiry for session {SessionId} to {ExpiresAt}",
            sessionId, session.ExpiresAt);
    }

    /// <inheritdoc />
    public async Task<int> GetActiveSessionCountAsync(Guid userId, CancellationToken ct)
    {
        return await _db.Sessions
            .CountAsync(s => s.UserId == userId && s.IsActive && s.ExpiresAt > DateTimeOffset.UtcNow, ct);
    }
}
