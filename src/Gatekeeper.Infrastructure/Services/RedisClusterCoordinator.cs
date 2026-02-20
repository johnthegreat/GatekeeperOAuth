using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using System.Text.Json;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Redis-backed cluster coordinator providing distributed locking, leader
/// election, and cluster member health tracking.
/// </summary>
public sealed class RedisClusterCoordinator : IClusterCoordinator
{
    private readonly IDistributedCache _cache;
    private readonly ILogger<RedisClusterCoordinator> _logger;
    private readonly string _nodeId;

    private const string LockPrefix = "gk:lock:";
    private const string LeaderPrefix = "gk:leader:";
    private const string HeartbeatPrefix = "gk:heartbeat:";
    private const string MembersKey = "gk:cluster:members";
    private static readonly TimeSpan HeartbeatTtl = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Initializes a new instance of <see cref="RedisClusterCoordinator"/>.
    /// </summary>
    public RedisClusterCoordinator(
        IDistributedCache cache,
        ILogger<RedisClusterCoordinator> logger)
    {
        _cache = cache;
        _logger = logger;
        _nodeId = $"{Environment.MachineName}:{Environment.ProcessId}";
    }

    /// <inheritdoc />
    public async Task<IAsyncDisposable?> AcquireLockAsync(
        string lockName,
        TimeSpan expiry,
        TimeSpan timeout,
        CancellationToken ct)
    {
        string key = $"{LockPrefix}{lockName}";
        string lockValue = Guid.NewGuid().ToString("N");
        DateTimeOffset deadline = DateTimeOffset.UtcNow.Add(timeout);

        while (DateTimeOffset.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();

            // Try to set key only if it doesn't exist (simulated via GetAsync + SetAsync).
            string? existing = await _cache.GetStringAsync(key, ct);
            if (existing is null)
            {
                await _cache.SetStringAsync(key, lockValue, new DistributedCacheEntryOptions
                {
                    AbsoluteExpirationRelativeToNow = expiry
                }, ct);

                // Verify we won the race.
                string? check = await _cache.GetStringAsync(key, ct);
                if (check == lockValue)
                {
                    _logger.LogDebug("Acquired lock {LockName} with value {LockValue}", lockName, lockValue);
                    return new LockHandle(_cache, key, lockValue, _logger);
                }
            }

            await Task.Delay(TimeSpan.FromMilliseconds(50), ct);
        }

        _logger.LogWarning("Failed to acquire lock {LockName} within {Timeout}", lockName, timeout);
        return null;
    }

    /// <inheritdoc />
    public async Task<bool> TryBecomeLeaderAsync(string taskName, CancellationToken ct)
    {
        string key = $"{LeaderPrefix}{taskName}";
        string? currentLeader = await _cache.GetStringAsync(key, ct);

        if (currentLeader == _nodeId)
        {
            // Refresh leadership TTL.
            await _cache.SetStringAsync(key, _nodeId, new DistributedCacheEntryOptions
            {
                AbsoluteExpirationRelativeToNow = HeartbeatTtl
            }, ct);
            return true;
        }

        if (currentLeader is not null)
            return false;

        // Attempt to claim leadership.
        await _cache.SetStringAsync(key, _nodeId, new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = HeartbeatTtl
        }, ct);

        // Verify we won.
        string? check = await _cache.GetStringAsync(key, ct);
        if (check == _nodeId)
        {
            _logger.LogInformation("Node {NodeId} became leader for task {TaskName}", _nodeId, taskName);
            return true;
        }

        return false;
    }

    /// <inheritdoc />
    public async Task<bool> IsLeaderAsync(string taskName, CancellationToken ct)
    {
        string key = $"{LeaderPrefix}{taskName}";
        string? currentLeader = await _cache.GetStringAsync(key, ct);
        return currentLeader == _nodeId;
    }

    /// <inheritdoc />
    public async Task HeartbeatAsync(CancellationToken ct)
    {
        string key = $"{HeartbeatPrefix}{_nodeId}";
        string timestamp = DateTimeOffset.UtcNow.ToString("O");

        await _cache.SetStringAsync(key, timestamp, new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = HeartbeatTtl
        }, ct);

        // Track this node in the members set (stored as JSON array).
        await UpdateMemberRegistryAsync(ct);

        _logger.LogDebug("Heartbeat sent for node {NodeId}", _nodeId);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<ClusterMemberInfo>> GetClusterMembersAsync(CancellationToken ct)
    {
        string? membersJson = await _cache.GetStringAsync(MembersKey, ct);
        if (membersJson is null)
            return [];

        List<string>? nodeIds = JsonSerializer.Deserialize<List<string>>(membersJson);
        if (nodeIds is null)
            return [];

        var members = new List<ClusterMemberInfo>();
        DateTimeOffset now = DateTimeOffset.UtcNow;

        foreach (string nodeId in nodeIds)
        {
            string hbKey = $"{HeartbeatPrefix}{nodeId}";
            string? hbValue = await _cache.GetStringAsync(hbKey, ct);

            DateTimeOffset lastHeartbeat = hbValue is not null && DateTimeOffset.TryParse(hbValue, out DateTimeOffset parsed)
                ? parsed
                : DateTimeOffset.MinValue;

            bool isHealthy = (now - lastHeartbeat) < HeartbeatTtl;

            members.Add(new ClusterMemberInfo(nodeId, lastHeartbeat, isHealthy));
        }

        return members;
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private async Task UpdateMemberRegistryAsync(CancellationToken ct)
    {
        string? membersJson = await _cache.GetStringAsync(MembersKey, ct);
        List<string> nodeIds = membersJson is not null
            ? JsonSerializer.Deserialize<List<string>>(membersJson) ?? []
            : [];

        if (!nodeIds.Contains(_nodeId))
        {
            nodeIds.Add(_nodeId);
            await _cache.SetStringAsync(MembersKey, JsonSerializer.Serialize(nodeIds),
                new DistributedCacheEntryOptions
                {
                    AbsoluteExpirationRelativeToNow = TimeSpan.FromHours(24)
                }, ct);
        }
    }

    /// <summary>
    /// Disposable handle that releases the distributed lock.
    /// </summary>
    private sealed class LockHandle : IAsyncDisposable
    {
        private readonly IDistributedCache _cache;
        private readonly string _key;
        private readonly string _value;
        private readonly ILogger _logger;
        private bool _disposed;

        public LockHandle(IDistributedCache cache, string key, string value, ILogger logger)
        {
            _cache = cache;
            _key = key;
            _value = value;
            _logger = logger;
        }

        public async ValueTask DisposeAsync()
        {
            if (_disposed) return;
            _disposed = true;

            // Only release if we still own the lock.
            string? current = await _cache.GetStringAsync(_key);
            if (current == _value)
            {
                await _cache.RemoveAsync(_key);
                _logger.LogDebug("Released lock {Key}", _key);
            }
        }
    }
}
