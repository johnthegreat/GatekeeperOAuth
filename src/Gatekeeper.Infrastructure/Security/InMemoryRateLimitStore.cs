using System.Collections.Concurrent;
using Gatekeeper.Core.Interfaces;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// In-memory rate limit store for Phase 1. Replaced by Redis-backed store
/// in multi-instance deployments. Counters auto-expire after their window.
/// </summary>
public sealed class InMemoryRateLimitStore : IRateLimitStore
{
    private readonly ConcurrentDictionary<string, (int Count, DateTimeOffset ExpiresAt)> _counters = new();

    /// <inheritdoc />
    public Task<bool> IsRateLimitedAsync(string key, int maxRequests, TimeSpan window, CancellationToken ct)
    {
        CleanupExpired();

        if (_counters.TryGetValue(key, out var entry))
        {
            if (DateTimeOffset.UtcNow > entry.ExpiresAt)
            {
                _counters.TryRemove(key, out _);
                return Task.FromResult(false);
            }

            return Task.FromResult(entry.Count >= maxRequests);
        }

        return Task.FromResult(false);
    }

    /// <inheritdoc />
    public Task IncrementAsync(string key, TimeSpan window, CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;

        _counters.AddOrUpdate(
            key,
            _ => (1, now.Add(window)),
            (_, existing) =>
            {
                if (now > existing.ExpiresAt)
                    return (1, now.Add(window));
                return (existing.Count + 1, existing.ExpiresAt);
            });

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task ResetAsync(string key, CancellationToken ct)
    {
        _counters.TryRemove(key, out _);
        return Task.CompletedTask;
    }

    private void CleanupExpired()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (var kvp in _counters)
        {
            if (now > kvp.Value.ExpiresAt)
                _counters.TryRemove(kvp.Key, out _);
        }
    }
}
