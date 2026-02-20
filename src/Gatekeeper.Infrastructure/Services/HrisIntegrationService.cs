using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Orchestrates HRIS integrations — dispatches sync operations to the correct provider
/// and manages configuration CRUD.
/// </summary>
public sealed class HrisIntegrationService : IHrisIntegrationService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEnumerable<IHrisProvider> _providers;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<HrisIntegrationService> _logger;

    public HrisIntegrationService(
        GatekeeperDbContext db,
        IEnumerable<IHrisProvider> providers,
        IEventPublisher eventPublisher,
        ILogger<HrisIntegrationService> logger)
    {
        _db = db;
        _providers = providers;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<HrisSyncResult> TriggerSyncAsync(Guid configId, Guid tenantId, CancellationToken ct)
    {
        var config = await _db.Set<HrisIntegrationConfig>()
            .FirstOrDefaultAsync(c => c.Id == configId && c.TenantId == tenantId, ct);

        if (config is null)
            return new HrisSyncResult(false, Errors: new[] { "Configuration not found." });

        var provider = _providers.FirstOrDefault(p => p.ProviderType == config.ProviderType);
        if (provider is null)
            return new HrisSyncResult(false, Errors: new[] { $"No provider registered for {config.ProviderType}." });

        config.LastSyncStatus = "InProgress";
        await _db.SaveChangesAsync(ct);

        var userResult = config.SyncUsers
            ? await provider.SyncUsersAsync(config, ct)
            : new HrisSyncResult(true);

        var groupResult = config.SyncGroups
            ? await provider.SyncGroupsAsync(config, ct)
            : new HrisSyncResult(true);

        var allErrors = new List<string>();
        if (userResult.Errors is not null) allErrors.AddRange(userResult.Errors);
        if (groupResult.Errors is not null) allErrors.AddRange(groupResult.Errors);

        var combined = new HrisSyncResult(
            userResult.Success && groupResult.Success,
            userResult.UsersCreated,
            userResult.UsersUpdated,
            userResult.UsersDeactivated,
            groupResult.GroupsCreated,
            groupResult.GroupsUpdated,
            allErrors.Count > 0 ? allErrors : null,
            (userResult.Duration ?? TimeSpan.Zero) + (groupResult.Duration ?? TimeSpan.Zero));

        config.LastSyncAt = DateTimeOffset.UtcNow;
        config.LastSyncStatus = combined.Success ? "Success" : "Failed";
        config.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            combined.Success ? EventType.HrisSyncCompleted : EventType.HrisSyncFailed,
            tenantId, ActorType.System, null, "HrisSync", configId.ToString(),
            DateTimeOffset.UtcNow, null,
            new Dictionary<string, object>
            {
                ["provider"] = config.ProviderType.ToString(),
                ["usersCreated"] = combined.UsersCreated,
                ["usersUpdated"] = combined.UsersUpdated,
                ["usersDeactivated"] = combined.UsersDeactivated,
                ["groupsCreated"] = combined.GroupsCreated,
                ["groupsUpdated"] = combined.GroupsUpdated
            }), ct);

        return combined;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<HrisIntegrationConfig>> GetConfigsAsync(Guid tenantId, CancellationToken ct)
    {
        return await _db.Set<HrisIntegrationConfig>()
            .Where(c => c.TenantId == tenantId)
            .OrderBy(c => c.Name)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<HrisIntegrationConfig?> GetConfigAsync(Guid id, Guid tenantId, CancellationToken ct)
    {
        return await _db.Set<HrisIntegrationConfig>()
            .FirstOrDefaultAsync(c => c.Id == id && c.TenantId == tenantId, ct);
    }

    /// <inheritdoc />
    public async Task<HrisIntegrationConfig> CreateConfigAsync(HrisIntegrationConfig config, CancellationToken ct)
    {
        config.Id = Guid.NewGuid();
        config.CreatedAt = DateTimeOffset.UtcNow;
        _db.Set<HrisIntegrationConfig>().Add(config);
        await _db.SaveChangesAsync(ct);
        return config;
    }

    /// <inheritdoc />
    public async Task<HrisIntegrationConfig?> UpdateConfigAsync(HrisIntegrationConfig config, CancellationToken ct)
    {
        var existing = await _db.Set<HrisIntegrationConfig>()
            .FirstOrDefaultAsync(c => c.Id == config.Id && c.TenantId == config.TenantId, ct);
        if (existing is null) return null;

        existing.Name = config.Name;
        existing.ProviderType = config.ProviderType;
        existing.ApiBaseUrl = config.ApiBaseUrl;
        existing.ApiKey = config.ApiKey;
        existing.Subdomain = config.Subdomain;
        existing.SyncUsers = config.SyncUsers;
        existing.SyncGroups = config.SyncGroups;
        existing.SyncIntervalMinutes = config.SyncIntervalMinutes;
        existing.IsEnabled = config.IsEnabled;
        existing.AttributeMapping = config.AttributeMapping;
        existing.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);
        return existing;
    }

    /// <inheritdoc />
    public async Task<bool> DeleteConfigAsync(Guid id, Guid tenantId, CancellationToken ct)
    {
        var existing = await _db.Set<HrisIntegrationConfig>()
            .FirstOrDefaultAsync(c => c.Id == id && c.TenantId == tenantId, ct);
        if (existing is null) return false;

        _db.Set<HrisIntegrationConfig>().Remove(existing);
        await _db.SaveChangesAsync(ct);
        return true;
    }

    /// <inheritdoc />
    public async Task<bool> TestConnectionAsync(Guid configId, Guid tenantId, CancellationToken ct)
    {
        var config = await _db.Set<HrisIntegrationConfig>()
            .FirstOrDefaultAsync(c => c.Id == configId && c.TenantId == tenantId, ct);
        if (config is null) return false;

        var provider = _providers.FirstOrDefault(p => p.ProviderType == config.ProviderType);
        if (provider is null) return false;

        return await provider.TestConnectionAsync(config, ct);
    }
}
