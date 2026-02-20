using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Detects users who have not logged in within a configurable threshold.
/// Publishes <see cref="EventType.InactiveUserDetected"/> events for
/// newly identified inactive users.
/// </summary>
public sealed class InactiveUserDetectionService : IInactiveUserDetectionService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<InactiveUserDetectionService> _logger;

    /// <summary>
    /// Initialises a new instance of <see cref="InactiveUserDetectionService"/>.
    /// </summary>
    public InactiveUserDetectionService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<InactiveUserDetectionService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<List<User>> GetInactiveUsersAsync(
        int thresholdDays, int page, int pageSize, CancellationToken ct)
    {
        DateTimeOffset cutoff = DateTimeOffset.UtcNow.AddDays(-thresholdDays);

        List<User> inactiveUsers = await _db.Users
            .Where(u => u.IsActive && (u.LastLoginAt == null || u.LastLoginAt < cutoff))
            .OrderBy(u => u.LastLoginAt ?? u.CreatedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);

        // Publish InactiveUserDetected event for each user found.
        Guid? tenantId = _tenantProvider.GetCurrentTenantId();
        foreach (User user in inactiveUsers)
        {
            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.InactiveUserDetected,
                tenantId,
                ActorType.System,
                null,
                "User",
                user.Id.ToString(),
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object>
                {
                    ["user_id"] = user.Id.ToString(),
                    ["username"] = user.Username,
                    ["last_login_at"] = user.LastLoginAt?.ToString("o") ?? "never",
                    ["threshold_days"] = thresholdDays
                }
            ), ct);
        }

        _logger.LogInformation(
            "Found {Count} inactive users (threshold: {ThresholdDays} days, page: {Page})",
            inactiveUsers.Count, thresholdDays, page);

        return inactiveUsers;
    }

    /// <inheritdoc />
    public async Task<int> CountInactiveUsersAsync(int thresholdDays, CancellationToken ct)
    {
        DateTimeOffset cutoff = DateTimeOffset.UtcNow.AddDays(-thresholdDays);

        int count = await _db.Users
            .Where(u => u.IsActive && (u.LastLoginAt == null || u.LastLoginAt < cutoff))
            .CountAsync(ct);

        return count;
    }
}
