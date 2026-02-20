using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Triggers a hot configuration reload by evicting all entries from the in-process
/// <see cref="IMemoryCache"/> and publishing a <c>ConfigurationChanged</c> domain event.
/// Options bound via <c>IOptionsMonitor&lt;T&gt;</c> reload automatically from their
/// backing providers; this service handles caches that require explicit invalidation.
/// </summary>
public sealed class ConfigReloadService : IConfigReloadService
{
    private readonly IMemoryCache _cache;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<ConfigReloadService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="ConfigReloadService"/>.
    /// </summary>
    public ConfigReloadService(
        IMemoryCache cache,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<ConfigReloadService> logger)
    {
        _cache = cache;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task ReloadAsync(CancellationToken ct)
    {
        Guid? tenantId = _tenantProvider.GetCurrentTenantId();

        // Compact the memory cache by removing 100 % of its entries.
        // MemoryCache.Compact(1.0) forces eviction of all tracked entries.
        if (_cache is MemoryCache concreteCache)
        {
            concreteCache.Compact(1.0);
            _logger.LogInformation("Memory cache compacted during config reload");
        }
        else
        {
            _logger.LogWarning(
                "IMemoryCache implementation is not MemoryCache; full cache eviction skipped during reload");
        }

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.ConfigurationChanged,
            TenantId: tenantId,
            ActorType: ActorType.Admin,
            ActorId: null,
            TargetType: "Configuration",
            TargetId: null,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object> { ["action"] = "reload" }
        ), ct);

        _logger.LogInformation("Configuration reload completed");
    }
}
