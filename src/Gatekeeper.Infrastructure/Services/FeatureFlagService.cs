using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Database-backed feature flag service with short-lived in-memory caching.
/// Cache TTL is 30 seconds to balance read performance against config-change latency.
/// Rollout gating uses a deterministic SHA-256 hash of (key + contextId) so that
/// a given user/tenant always receives a consistent experience within the rollout window.
/// </summary>
public sealed class FeatureFlagService : IFeatureFlagService
{
    private const int CacheTtlSeconds = 30;
    private const string CacheKeyAll = "feature_flags:all";
    private static string CacheKeyForKey(string key) => $"feature_flags:key:{key}";

    private readonly GatekeeperDbContext _db;
    private readonly IMemoryCache _cache;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<FeatureFlagService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="FeatureFlagService"/>.
    /// </summary>
    public FeatureFlagService(
        GatekeeperDbContext db,
        IMemoryCache cache,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<FeatureFlagService> logger)
    {
        _db = db;
        _cache = cache;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    // ── IsEnabled overloads ──────────────────────────────────────

    /// <inheritdoc />
    public async Task<bool> IsEnabledAsync(string key, CancellationToken ct)
        => await IsEnabledAsync(key, tenantId: null, ct);

    /// <inheritdoc />
    public async Task<bool> IsEnabledAsync(string key, Guid? tenantId, CancellationToken ct)
    {
        // Prefer tenant-scoped record when tenantId is provided; fall back to global.
        FeatureFlag? flag = tenantId.HasValue
            ? await FindTenantOrGlobalAsync(key, tenantId.Value, ct)
            : await GetAsync(key, ct);

        if (flag is null || !flag.IsEnabled)
            return false;

        if (flag.RolloutPercentage.HasValue)
        {
            string contextKey = tenantId.HasValue ? tenantId.Value.ToString() : key;
            return IsInRollout(key, contextKey, flag.RolloutPercentage.Value);
        }

        return true;
    }

    // ── CRUD ─────────────────────────────────────────────────────

    /// <inheritdoc />
    public async Task<FeatureFlag?> GetAsync(string key, CancellationToken ct)
    {
        string cacheKey = CacheKeyForKey(key);

        if (_cache.TryGetValue(cacheKey, out FeatureFlag? cached))
            return cached;

        // Load the global (null TenantId) record for this key.
        FeatureFlag? flag = await _db.FeatureFlags
            .AsNoTracking()
            .FirstOrDefaultAsync(f => f.Key == key && f.TenantId == null, ct);

        _cache.Set(cacheKey, flag, TimeSpan.FromSeconds(CacheTtlSeconds));
        return flag;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<FeatureFlag>> GetAllAsync(CancellationToken ct)
    {
        if (_cache.TryGetValue(CacheKeyAll, out IReadOnlyList<FeatureFlag>? cached) && cached is not null)
            return cached;

        IReadOnlyList<FeatureFlag> flags = await _db.FeatureFlags
            .AsNoTracking()
            .OrderBy(f => f.Key)
            .ThenBy(f => f.TenantId)
            .ToListAsync(ct);

        _cache.Set(CacheKeyAll, flags, TimeSpan.FromSeconds(CacheTtlSeconds));
        return flags;
    }

    /// <inheritdoc />
    public async Task<FeatureFlag> CreateAsync(FeatureFlag flag, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        flag.Id = Guid.NewGuid();
        flag.CreatedAt = DateTime.UtcNow;
        flag.UpdatedAt = null;

        _db.FeatureFlags.Add(flag);
        await _db.SaveChangesAsync(ct);

        InvalidateFlagCache(flag.Key);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.ConfigurationChanged,
            TenantId: tenantId == Guid.Empty ? null : tenantId,
            ActorType: ActorType.Admin,
            ActorId: null,
            TargetType: "FeatureFlag",
            TargetId: flag.Key,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object> { ["action"] = "created", ["key"] = flag.Key }
        ), ct);

        _logger.LogInformation("Created feature flag {FlagKey} (enabled={IsEnabled})", flag.Key, flag.IsEnabled);

        return flag;
    }

    /// <inheritdoc />
    public async Task<FeatureFlag> UpdateAsync(FeatureFlag flag, CancellationToken ct)
    {
        flag.UpdatedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync(ct);

        InvalidateFlagCache(flag.Key);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.ConfigurationChanged,
            TenantId: flag.TenantId,
            ActorType: ActorType.Admin,
            ActorId: null,
            TargetType: "FeatureFlag",
            TargetId: flag.Key,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object> { ["action"] = "updated", ["key"] = flag.Key }
        ), ct);

        _logger.LogInformation("Updated feature flag {FlagKey} (enabled={IsEnabled})", flag.Key, flag.IsEnabled);

        return flag;
    }

    /// <inheritdoc />
    public async Task DeleteAsync(string key, CancellationToken ct)
    {
        FeatureFlag flag = await _db.FeatureFlags
            .FirstOrDefaultAsync(f => f.Key == key && f.TenantId == null, ct)
            ?? throw new InvalidOperationException($"Feature flag '{key}' not found.");

        _db.FeatureFlags.Remove(flag);
        await _db.SaveChangesAsync(ct);

        InvalidateFlagCache(key);

        _logger.LogInformation("Deleted feature flag {FlagKey}", key);
    }

    // ── Internal helpers ─────────────────────────────────────────

    /// <summary>
    /// Returns the tenant-scoped flag if one exists, otherwise falls back to the global flag.
    /// </summary>
    private async Task<FeatureFlag?> FindTenantOrGlobalAsync(string key, Guid tenantId, CancellationToken ct)
    {
        // Load both tenant-specific and global records in a single query.
        List<FeatureFlag> candidates = await _db.FeatureFlags
            .AsNoTracking()
            .Where(f => f.Key == key && (f.TenantId == tenantId || f.TenantId == null))
            .ToListAsync(ct);

        // Tenant-scoped record takes precedence over global.
        return candidates.FirstOrDefault(f => f.TenantId == tenantId)
               ?? candidates.FirstOrDefault(f => f.TenantId == null);
    }

    /// <summary>
    /// Removes the per-key and the "all flags" cache entries so the next read hits the DB.
    /// </summary>
    private void InvalidateFlagCache(string key)
    {
        _cache.Remove(CacheKeyForKey(key));
        _cache.Remove(CacheKeyAll);
    }

    /// <summary>
    /// Deterministically maps (flagKey, contextId) to a 0–99 bucket and compares against the
    /// rollout percentage. The SHA-256 hash ensures uniform distribution without requiring
    /// a random seed or external state.
    /// </summary>
    /// <param name="flagKey">The feature flag key.</param>
    /// <param name="contextId">A per-user or per-tenant identifier that remains stable across calls.</param>
    /// <param name="percentage">The rollout percentage (1–100).</param>
    /// <returns><c>true</c> when the context falls within the rollout bucket.</returns>
    public static bool IsInRollout(string flagKey, string contextId, int percentage)
    {
        if (percentage <= 0) return false;
        if (percentage >= 100) return true;

        byte[] input = Encoding.UTF8.GetBytes($"{flagKey}:{contextId}");
        byte[] hash = SHA256.HashData(input);

        // Take the first 4 bytes as a uint32 and map to 0-99.
        uint bucket = (BitConverter.ToUInt32(hash, 0) % 100);
        return bucket < (uint)percentage;
    }
}
