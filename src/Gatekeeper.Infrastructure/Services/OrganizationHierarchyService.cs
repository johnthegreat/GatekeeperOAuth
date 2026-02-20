using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Configuration;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Implements hierarchical organization traversal, movement, and depth management.
/// Validates circular reference prevention and enforces maximum depth via
/// <see cref="OrganizationHierarchyOptions.MaxDepth"/>.
/// </summary>
public sealed class OrganizationHierarchyService : IOrganizationHierarchyService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly OrganizationHierarchyOptions _options;
    private readonly ILogger<OrganizationHierarchyService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="OrganizationHierarchyService"/>.
    /// </summary>
    public OrganizationHierarchyService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        IOptions<OrganizationHierarchyOptions> options,
        ILogger<OrganizationHierarchyService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<List<Organization>> GetAncestorsAsync(Guid organizationId, CancellationToken ct)
    {
        List<Organization> ancestors = [];

        Organization? current = await _db.Organizations
            .AsNoTracking()
            .FirstOrDefaultAsync(o => o.Id == organizationId, ct);

        while (current?.ParentOrganizationId is not null)
        {
            Organization? parent = await _db.Organizations
                .AsNoTracking()
                .FirstOrDefaultAsync(o => o.Id == current.ParentOrganizationId, ct);

            if (parent is null)
                break;

            ancestors.Add(parent);
            current = parent;
        }

        return ancestors;
    }

    /// <inheritdoc />
    public async Task<List<Organization>> GetDescendantsAsync(Guid organizationId, CancellationToken ct)
    {
        List<Organization> descendants = [];
        Queue<Guid> queue = new();
        queue.Enqueue(organizationId);

        while (queue.Count > 0)
        {
            Guid parentId = queue.Dequeue();
            List<Organization> children = await _db.Organizations
                .AsNoTracking()
                .Where(o => o.ParentOrganizationId == parentId)
                .ToListAsync(ct);

            foreach (Organization child in children)
            {
                descendants.Add(child);
                queue.Enqueue(child.Id);
            }
        }

        return descendants;
    }

    /// <inheritdoc />
    public async Task MoveAsync(Guid organizationId, Guid? newParentId, CancellationToken ct)
    {
        Organization org = await _db.Organizations
            .FirstOrDefaultAsync(o => o.Id == organizationId, ct)
            ?? throw new InvalidOperationException($"Organization '{organizationId}' not found.");

        if (newParentId is not null)
        {
            // Validate the new parent exists
            bool parentExists = await _db.Organizations
                .AnyAsync(o => o.Id == newParentId, ct);
            if (!parentExists)
                throw new InvalidOperationException($"Parent organization '{newParentId}' not found.");

            // Guard against circular reference: ensure organizationId is not an ancestor of newParentId
            List<Organization> newParentAncestors = await GetAncestorsAsync(newParentId.Value, ct);
            if (newParentAncestors.Any(a => a.Id == organizationId) || newParentId == organizationId)
            {
                throw new InvalidOperationException(
                    "Cannot move organization: the target parent is a descendant of the organization being moved (circular reference).");
            }

            // Enforce max depth: compute how deep the new parent is, then add 1 for the moved org
            int newParentDepth = await GetDepthAsync(newParentId.Value, ct);
            if (newParentDepth + 1 > _options.MaxDepth)
            {
                throw new InvalidOperationException(
                    $"Cannot move organization: maximum hierarchy depth of {_options.MaxDepth} would be exceeded.");
            }
        }

        Guid? oldParentId = org.ParentOrganizationId;
        org.ParentOrganizationId = newParentId;
        org.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Organization {OrganizationId} moved from parent {OldParentId} to {NewParentId}.",
            organizationId, oldParentId, newParentId);

        // TODO:HOOK:ORG_HIERARCHY_CHANGED — Phase 7: Notify downstream systems of hierarchy change
        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.OrganizationHierarchyChanged,
            TenantId: _tenantProvider.GetCurrentTenantId(),
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "Organization",
            TargetId: organizationId.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["oldParentId"] = oldParentId?.ToString() ?? "(none)",
                ["newParentId"] = newParentId?.ToString() ?? "(none)"
            }), ct);
    }

    /// <inheritdoc />
    public async Task<int> GetDepthAsync(Guid organizationId, CancellationToken ct)
    {
        int depth = 0;

        Organization? current = await _db.Organizations
            .AsNoTracking()
            .FirstOrDefaultAsync(o => o.Id == organizationId, ct);

        while (current?.ParentOrganizationId is not null)
        {
            depth++;
            current = await _db.Organizations
                .AsNoTracking()
                .FirstOrDefaultAsync(o => o.Id == current.ParentOrganizationId, ct);
        }

        return depth;
    }
}
