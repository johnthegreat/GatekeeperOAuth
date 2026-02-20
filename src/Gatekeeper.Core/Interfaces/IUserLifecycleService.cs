using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for managing user lifecycle state transitions, account status changes,
/// and administrative actions such as suspend, block, and delete.
/// </summary>
public interface IUserLifecycleService
{
    /// <summary>Transitions a user to a new status with validation of allowed transitions.</summary>
    Task<User> TransitionStatusAsync(Guid userId, UserStatus newStatus, CancellationToken ct);

    /// <summary>Suspends a user account, immediately revoking all active sessions.</summary>
    Task<User> SuspendAsync(Guid userId, CancellationToken ct);

    /// <summary>Reactivates a suspended or inactive user account.</summary>
    Task<User> ReactivateAsync(Guid userId, CancellationToken ct);

    /// <summary>Soft-deletes a user account, revoking sessions and marking as deleted.</summary>
    Task<User> SoftDeleteAsync(Guid userId, CancellationToken ct);

    /// <summary>Initiates an admin-triggered password reset for a user.</summary>
    Task ForcePasswordResetAsync(Guid userId, CancellationToken ct);

    /// <summary>Gets the allowed target statuses for a user's current status.</summary>
    IReadOnlyList<UserStatus> GetAllowedTransitions(UserStatus currentStatus);
}
