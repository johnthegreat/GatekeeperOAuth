using System.Collections.Concurrent;
using Gatekeeper.Core.Interfaces;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// In-memory token revocation store for Phase 1.
/// Replaced by Redis-backed store with DB fallback in multi-instance deployments.
/// </summary>
public sealed class InMemoryTokenRevocationStore : ITokenRevocationStore
{
    private readonly ConcurrentDictionary<string, DateTimeOffset> _revokedTokens = new();

    /// <inheritdoc />
    public Task RevokeAsync(string jti, DateTimeOffset expiresAt, CancellationToken ct)
    {
        _revokedTokens[jti] = expiresAt;
        CleanupExpired();
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<bool> IsRevokedAsync(string jti, CancellationToken ct)
    {
        if (_revokedTokens.TryGetValue(jti, out DateTimeOffset expiresAt))
        {
            if (DateTimeOffset.UtcNow > expiresAt)
            {
                _revokedTokens.TryRemove(jti, out _);
                return Task.FromResult(false);
            }
            return Task.FromResult(true);
        }
        return Task.FromResult(false);
    }

    private void CleanupExpired()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (var kvp in _revokedTokens)
        {
            if (now > kvp.Value)
                _revokedTokens.TryRemove(kvp.Key, out _);
        }
    }
}
