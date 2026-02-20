using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages UMA 2.0 resource registrations.
/// </summary>
public sealed class UmaResourceService : IUmaResourceService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _events;
    private readonly ILogger<UmaResourceService> _logger;

    public UmaResourceService(GatekeeperDbContext db, IEventPublisher events, ILogger<UmaResourceService> logger)
    {
        _db = db;
        _events = events;
        _logger = logger;
    }

    public async Task<UmaResource> CreateAsync(Guid tenantId, Guid resourceServerId, Guid ownerId,
        string name, string? type, string? iconUri, string? description, string scopes,
        CancellationToken ct)
    {
        var resource = new UmaResource
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            ResourceServerId = resourceServerId,
            OwnerId = ownerId,
            Name = name,
            Type = type,
            IconUri = iconUri,
            Description = description,
            Scopes = scopes,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.UmaResources.Add(resource);
        await _db.SaveChangesAsync(ct);

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.UmaResourceRegistered, tenantId,
            ActorType.System, resourceServerId.ToString(), "UmaResource", resource.Id.ToString(),
            DateTimeOffset.UtcNow, null, new Dictionary<string, object> { ["name"] = name }), ct);

        _logger.LogInformation("UMA resource {ResourceId} registered by RS {ResourceServerId}", resource.Id, resourceServerId);
        return resource;
    }

    public async Task<UmaResource?> GetByIdAsync(Guid tenantId, Guid resourceId, CancellationToken ct)
    {
        return await _db.UmaResources
            .Where(r => r.TenantId == tenantId && r.Id == resourceId)
            .FirstOrDefaultAsync(ct);
    }

    public async Task<IReadOnlyList<UmaResource>> ListByResourceServerAsync(Guid tenantId, Guid resourceServerId, CancellationToken ct)
    {
        return await _db.UmaResources
            .Where(r => r.TenantId == tenantId && r.ResourceServerId == resourceServerId)
            .OrderByDescending(r => r.CreatedAt)
            .ToListAsync(ct);
    }

    public async Task<IReadOnlyList<UmaResource>> ListByOwnerAsync(Guid tenantId, Guid ownerId, CancellationToken ct)
    {
        return await _db.UmaResources
            .Where(r => r.TenantId == tenantId && r.OwnerId == ownerId)
            .OrderByDescending(r => r.CreatedAt)
            .ToListAsync(ct);
    }

    public async Task<UmaResource?> UpdateAsync(Guid tenantId, Guid resourceId,
        string name, string? type, string? iconUri, string? description, string scopes,
        CancellationToken ct)
    {
        UmaResource? resource = await _db.UmaResources
            .Where(r => r.TenantId == tenantId && r.Id == resourceId)
            .FirstOrDefaultAsync(ct);

        if (resource is null) return null;

        resource.Name = name;
        resource.Type = type;
        resource.IconUri = iconUri;
        resource.Description = description;
        resource.Scopes = scopes;
        resource.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.UmaResourceUpdated, tenantId,
            ActorType.System, null, "UmaResource", resource.Id.ToString(),
            DateTimeOffset.UtcNow, null, null), ct);

        return resource;
    }

    public async Task<bool> DeleteAsync(Guid tenantId, Guid resourceId, CancellationToken ct)
    {
        UmaResource? resource = await _db.UmaResources
            .Where(r => r.TenantId == tenantId && r.Id == resourceId)
            .FirstOrDefaultAsync(ct);

        if (resource is null) return false;

        _db.UmaResources.Remove(resource);
        await _db.SaveChangesAsync(ct);

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.UmaResourceDeleted, tenantId,
            ActorType.System, null, "UmaResource", resourceId.ToString(),
            DateTimeOffset.UtcNow, null, null), ct);

        return true;
    }
}
