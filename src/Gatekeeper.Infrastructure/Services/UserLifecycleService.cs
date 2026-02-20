using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages user lifecycle state transitions and administrative actions.
/// </summary>
public sealed class UserLifecycleService : IUserLifecycleService
{
    private readonly GatekeeperDbContext _db;
    private readonly ISessionManagementService _sessionManagement;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<UserLifecycleService> _logger;

    private static readonly Dictionary<UserStatus, UserStatus[]> AllowedTransitions = new()
    {
        [UserStatus.PendingVerification] = [UserStatus.Active, UserStatus.Deleted],
        [UserStatus.Active] = [UserStatus.Suspended, UserStatus.Locked, UserStatus.Inactive, UserStatus.Deleted],
        [UserStatus.Inactive] = [UserStatus.Active, UserStatus.Deleted],
        [UserStatus.Suspended] = [UserStatus.Active, UserStatus.Deleted],
        [UserStatus.Locked] = [UserStatus.Active, UserStatus.Suspended, UserStatus.Deleted],
        [UserStatus.Deleted] = []
    };

    public UserLifecycleService(
        GatekeeperDbContext db,
        ISessionManagementService sessionManagement,
        IEventPublisher eventPublisher,
        ILogger<UserLifecycleService> logger)
    {
        _db = db;
        _sessionManagement = sessionManagement;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<User> TransitionStatusAsync(Guid userId, UserStatus newStatus, CancellationToken ct)
    {
        User user = await _db.Users.FirstOrDefaultAsync(u => u.Id == userId, ct)
            ?? throw new InvalidOperationException("User not found.");

        IReadOnlyList<UserStatus> allowed = GetAllowedTransitions(user.Status);
        if (!allowed.Contains(newStatus))
        {
            throw new InvalidOperationException(
                $"Cannot transition from {user.Status} to {newStatus}.");
        }

        UserStatus oldStatus = user.Status;
        user.Status = newStatus;
        user.IsActive = newStatus == UserStatus.Active;
        user.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        if (newStatus is UserStatus.Suspended or UserStatus.Locked or UserStatus.Deleted)
        {
            await _sessionManagement.RevokeAllUserSessionsAsync(userId, ct);
        }

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.AdminActionPerformed,
            user.TenantId,
            ActorType.Admin,
            null,
            "User",
            userId.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["action"] = "status_changed",
                ["from"] = oldStatus.ToString(),
                ["to"] = newStatus.ToString()
            }), ct);

        _logger.LogInformation(
            "User {UserId} status changed from {OldStatus} to {NewStatus}",
            userId, oldStatus, newStatus);

        return user;
    }

    /// <inheritdoc />
    public Task<User> SuspendAsync(Guid userId, CancellationToken ct)
        => TransitionStatusAsync(userId, UserStatus.Suspended, ct);

    /// <inheritdoc />
    public Task<User> ReactivateAsync(Guid userId, CancellationToken ct)
        => TransitionStatusAsync(userId, UserStatus.Active, ct);

    /// <inheritdoc />
    public Task<User> SoftDeleteAsync(Guid userId, CancellationToken ct)
        => TransitionStatusAsync(userId, UserStatus.Deleted, ct);

    /// <inheritdoc />
    public async Task ForcePasswordResetAsync(Guid userId, CancellationToken ct)
    {
        User user = await _db.Users.FirstOrDefaultAsync(u => u.Id == userId, ct)
            ?? throw new InvalidOperationException("User not found.");

        await _sessionManagement.RevokeAllUserSessionsAsync(userId, ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.UserPasswordResetRequested,
            user.TenantId,
            ActorType.Admin,
            null,
            "User",
            userId.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object> { ["admin_initiated"] = true }), ct);

        _logger.LogInformation("Admin-initiated password reset for user {UserId}", userId);
    }

    /// <inheritdoc />
    public IReadOnlyList<UserStatus> GetAllowedTransitions(UserStatus currentStatus)
    {
        return AllowedTransitions.TryGetValue(currentStatus, out UserStatus[]? transitions)
            ? transitions
            : [];
    }
}
