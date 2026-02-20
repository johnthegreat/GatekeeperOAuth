namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Coordinates distributed operations across cluster nodes including
/// distributed locking, leader election, and health tracking.
/// </summary>
public interface IClusterCoordinator
{
    /// <summary>
    /// Acquires a distributed lock with the specified name.
    /// Returns a disposable handle that releases the lock when disposed.
    /// Returns <c>null</c> if the lock could not be acquired within the timeout.
    /// </summary>
    /// <param name="lockName">Unique name identifying the resource to lock.</param>
    /// <param name="expiry">Maximum time the lock is held before automatic release.</param>
    /// <param name="timeout">Maximum time to wait to acquire the lock.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A disposable lock handle, or <c>null</c> if acquisition failed.</returns>
    Task<IAsyncDisposable?> AcquireLockAsync(
        string lockName,
        TimeSpan expiry,
        TimeSpan timeout,
        CancellationToken ct);

    /// <summary>
    /// Attempts to become the leader for a named task. Only one node can be
    /// the leader at a time. Leadership is maintained via periodic heartbeats.
    /// </summary>
    /// <param name="taskName">The background task requiring leadership.</param>
    /// <param name="ct">Cancellation token; cancelling relinquishes leadership.</param>
    /// <returns><c>true</c> if this node is now the leader for the task.</returns>
    Task<bool> TryBecomeLeaderAsync(string taskName, CancellationToken ct);

    /// <summary>
    /// Checks whether the current node is the leader for the named task.
    /// </summary>
    /// <param name="taskName">The background task to check leadership for.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns><c>true</c> if this node holds leadership.</returns>
    Task<bool> IsLeaderAsync(string taskName, CancellationToken ct);

    /// <summary>
    /// Sends a heartbeat indicating this node is alive.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    Task HeartbeatAsync(CancellationToken ct);

    /// <summary>
    /// Returns information about all known cluster members and their last heartbeat times.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>List of cluster member info records.</returns>
    Task<IReadOnlyList<ClusterMemberInfo>> GetClusterMembersAsync(CancellationToken ct);
}

/// <summary>
/// Represents the health status of a cluster member node.
/// </summary>
/// <param name="NodeId">Unique identifier for this cluster node.</param>
/// <param name="LastHeartbeat">UTC timestamp of the last heartbeat received.</param>
/// <param name="IsHealthy">Whether the node is considered healthy based on heartbeat recency.</param>
public sealed record ClusterMemberInfo(
    string NodeId,
    DateTimeOffset LastHeartbeat,
    bool IsHealthy);
