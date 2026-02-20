using System.Collections.Concurrent;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Registry for protocol adapters. Manages registration, lookup, and per-tenant
/// enable/disable configuration for exotic authentication protocols.
/// </summary>
public sealed class ProtocolAdapterRegistry : IProtocolAdapterRegistry
{
    private readonly IReadOnlyList<IProtocolAdapter> _adapters;
    private readonly Dictionary<string, IProtocolAdapter> _adapterMap;
    private readonly IEventPublisher _events;
    private readonly ILogger<ProtocolAdapterRegistry> _logger;

    // Static in-memory per-tenant protocol configuration (persists across scoped lifetimes)
    // Key: (tenantId, protocolName) → configuration
    private static readonly ConcurrentDictionary<(Guid, string), IDictionary<string, object>> _tenantConfig = new();
    private static readonly ConcurrentDictionary<(Guid, string), bool> _tenantEnabled = new();

    public ProtocolAdapterRegistry(
        IEnumerable<IProtocolAdapter> adapters,
        IEventPublisher events,
        ILogger<ProtocolAdapterRegistry> logger)
    {
        _adapters = adapters.ToList();
        _adapterMap = _adapters.ToDictionary(a => a.ProtocolName, StringComparer.OrdinalIgnoreCase);
        _events = events;
        _logger = logger;
    }

    public IReadOnlyList<IProtocolAdapter> GetAll() => _adapters;

    public IProtocolAdapter? Get(string protocolName)
    {
        _adapterMap.TryGetValue(protocolName, out IProtocolAdapter? adapter);
        return adapter;
    }

    public async Task<IReadOnlyList<ProtocolMetadata>> GetEnabledProtocolsAsync(Guid tenantId, CancellationToken ct)
    {
        var result = new List<ProtocolMetadata>();

        foreach (IProtocolAdapter adapter in _adapters)
        {
            bool enabled = await adapter.IsEnabledAsync(tenantId, ct)
                || _tenantEnabled.TryGetValue((tenantId, adapter.ProtocolName), out bool manuallyEnabled) && manuallyEnabled;

            if (enabled)
            {
                ProtocolMetadata metadata = await adapter.GetMetadataAsync(tenantId, ct);
                result.Add(metadata);
            }
        }

        return result;
    }

    public async Task EnableProtocolAsync(Guid tenantId, string protocolName, IDictionary<string, object>? configuration, CancellationToken ct)
    {
        if (!_adapterMap.ContainsKey(protocolName))
        {
            throw new ArgumentException($"Unknown protocol: {protocolName}", nameof(protocolName));
        }

        _tenantEnabled[(tenantId, protocolName)] = true;
        if (configuration is not null)
        {
            _tenantConfig[(tenantId, protocolName)] = configuration;
        }

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.ProtocolConfigurationChanged, tenantId,
            ActorType.System, null, "ProtocolAdapter", protocolName,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["action"] = "enabled",
                ["protocolName"] = protocolName
            }), ct);

        _logger.LogInformation("Protocol {ProtocolName} enabled for tenant {TenantId}", protocolName, tenantId);
    }

    public async Task UpdateProtocolConfigAsync(Guid tenantId, string protocolName, IDictionary<string, object> configuration, CancellationToken ct)
    {
        if (!_adapterMap.ContainsKey(protocolName))
        {
            throw new ArgumentException($"Unknown protocol: {protocolName}", nameof(protocolName));
        }

        _tenantConfig[(tenantId, protocolName)] = configuration;

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.ProtocolConfigurationChanged, tenantId,
            ActorType.System, null, "ProtocolAdapter", protocolName,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["action"] = "updated",
                ["protocolName"] = protocolName
            }), ct);

        _logger.LogInformation("Protocol {ProtocolName} config updated for tenant {TenantId}", protocolName, tenantId);
    }

    public async Task DisableProtocolAsync(Guid tenantId, string protocolName, CancellationToken ct)
    {
        if (!_adapterMap.ContainsKey(protocolName))
        {
            throw new ArgumentException($"Unknown protocol: {protocolName}", nameof(protocolName));
        }

        _tenantEnabled[(tenantId, protocolName)] = false;
        _tenantConfig.TryRemove((tenantId, protocolName), out _);

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.ProtocolConfigurationChanged, tenantId,
            ActorType.System, null, "ProtocolAdapter", protocolName,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["action"] = "disabled",
                ["protocolName"] = protocolName
            }), ct);

        _logger.LogInformation("Protocol {ProtocolName} disabled for tenant {TenantId}", protocolName, tenantId);
    }

    /// <summary>
    /// Gets tenant-specific configuration for a protocol, if any.
    /// </summary>
    public IDictionary<string, object>? GetTenantConfig(Guid tenantId, string protocolName)
    {
        _tenantConfig.TryGetValue((tenantId, protocolName), out IDictionary<string, object>? config);
        return config;
    }

    /// <summary>
    /// Checks if a protocol has been manually enabled for a tenant.
    /// </summary>
    public bool IsManuallyEnabled(Guid tenantId, string protocolName)
    {
        return _tenantEnabled.TryGetValue((tenantId, protocolName), out bool enabled) && enabled;
    }
}
