using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Service for UMA 2.0 policy CRUD operations. Policies define who can access
/// a resource and under what conditions — set by the resource owner.
/// </summary>
public interface IUmaPolicyService
{
    Task<UmaPolicy> CreateAsync(Guid tenantId, Guid resourceId, string name, string scopes, string? claimantConditionsJson, CancellationToken ct);
    Task<UmaPolicy?> GetByIdAsync(Guid tenantId, Guid policyId, CancellationToken ct);
    Task<IReadOnlyList<UmaPolicy>> ListByResourceAsync(Guid tenantId, Guid resourceId, CancellationToken ct);
    Task<UmaPolicy?> UpdateAsync(Guid tenantId, Guid policyId, string name, string scopes, string? claimantConditionsJson, CancellationToken ct);
    Task<bool> DeleteAsync(Guid tenantId, Guid policyId, CancellationToken ct);
}

public sealed class UmaPolicyService : IUmaPolicyService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _events;
    private readonly ILogger<UmaPolicyService> _logger;

    public UmaPolicyService(GatekeeperDbContext db, IEventPublisher events, ILogger<UmaPolicyService> logger)
    {
        _db = db;
        _events = events;
        _logger = logger;
    }

    public async Task<UmaPolicy> CreateAsync(Guid tenantId, Guid resourceId, string name, string scopes,
        string? claimantConditionsJson, CancellationToken ct)
    {
        var policy = new UmaPolicy
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            ResourceId = resourceId,
            Name = name,
            Scopes = scopes,
            ClaimantConditionsJson = claimantConditionsJson,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.UmaPolicies.Add(policy);
        await _db.SaveChangesAsync(ct);

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.UmaPolicyChanged, tenantId,
            ActorType.User, null, "UmaPolicy", policy.Id.ToString(),
            DateTimeOffset.UtcNow, null, new Dictionary<string, object> { ["action"] = "created" }), ct);

        _logger.LogInformation("UMA policy {PolicyId} created for resource {ResourceId}", policy.Id, resourceId);
        return policy;
    }

    public async Task<UmaPolicy?> GetByIdAsync(Guid tenantId, Guid policyId, CancellationToken ct)
    {
        return await _db.UmaPolicies
            .Where(p => p.TenantId == tenantId && p.Id == policyId)
            .FirstOrDefaultAsync(ct);
    }

    public async Task<IReadOnlyList<UmaPolicy>> ListByResourceAsync(Guid tenantId, Guid resourceId, CancellationToken ct)
    {
        return await _db.UmaPolicies
            .Where(p => p.TenantId == tenantId && p.ResourceId == resourceId)
            .OrderByDescending(p => p.CreatedAt)
            .ToListAsync(ct);
    }

    public async Task<UmaPolicy?> UpdateAsync(Guid tenantId, Guid policyId, string name, string scopes,
        string? claimantConditionsJson, CancellationToken ct)
    {
        UmaPolicy? policy = await _db.UmaPolicies
            .Where(p => p.TenantId == tenantId && p.Id == policyId)
            .FirstOrDefaultAsync(ct);

        if (policy is null) return null;

        policy.Name = name;
        policy.Scopes = scopes;
        policy.ClaimantConditionsJson = claimantConditionsJson;
        policy.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.UmaPolicyChanged, tenantId,
            ActorType.User, null, "UmaPolicy", policy.Id.ToString(),
            DateTimeOffset.UtcNow, null, new Dictionary<string, object> { ["action"] = "updated" }), ct);

        return policy;
    }

    public async Task<bool> DeleteAsync(Guid tenantId, Guid policyId, CancellationToken ct)
    {
        UmaPolicy? policy = await _db.UmaPolicies
            .Where(p => p.TenantId == tenantId && p.Id == policyId)
            .FirstOrDefaultAsync(ct);

        if (policy is null) return false;

        _db.UmaPolicies.Remove(policy);
        await _db.SaveChangesAsync(ct);

        return true;
    }
}
