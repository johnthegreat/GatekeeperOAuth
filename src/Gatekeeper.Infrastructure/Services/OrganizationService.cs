using System.Text.RegularExpressions;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages organizations and their memberships.
/// </summary>
public sealed partial class OrganizationService : IOrganizationService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<OrganizationService> _logger;

    public OrganizationService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<OrganizationService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<Organization?> FindByIdAsync(Guid id, CancellationToken ct)
    {
        return await _db.Organizations
            .Include(o => o.Members)
            .FirstOrDefaultAsync(o => o.Id == id, ct);
    }

    /// <inheritdoc />
    public async Task<Organization?> FindBySlugAsync(Guid tenantId, string slug, CancellationToken ct)
    {
        return await _db.Organizations
            .FirstOrDefaultAsync(o => o.TenantId == tenantId && o.Slug == slug, ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Organization>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct)
    {
        return await _db.Organizations
            .Where(o => o.TenantId == tenantId)
            .OrderBy(o => o.Name)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<Organization> CreateAsync(Organization organization, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        DateTimeOffset now = DateTimeOffset.UtcNow;

        organization.Id = Guid.NewGuid();
        organization.TenantId = tenantId;
        organization.Slug = GenerateSlug(organization.Name);
        organization.IsActive = true;
        organization.CreatedAt = now;
        organization.UpdatedAt = now;

        _db.Organizations.Add(organization);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.AdminActionPerformed,
            tenantId,
            ActorType.Admin,
            null,
            "Organization",
            organization.Id.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["action"] = "created",
                ["name"] = organization.Name
            }), ct);

        _logger.LogInformation("Created organization {OrganizationId} ({Name})", organization.Id, organization.Name);

        return organization;
    }

    /// <inheritdoc />
    public async Task<Organization> UpdateAsync(Organization organization, CancellationToken ct)
    {
        organization.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated organization {OrganizationId}", organization.Id);

        return organization;
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        Organization? org = await _db.Organizations.FindAsync([id], ct)
            ?? throw new InvalidOperationException("Organization not found.");

        _db.Organizations.Remove(org);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted organization {OrganizationId}", id);
    }

    /// <inheritdoc />
    public async Task<OrganizationMember> AddMemberAsync(
        Guid organizationId, Guid userId, OrganizationMemberRole role, CancellationToken ct)
    {
        bool exists = await _db.OrganizationMembers
            .AnyAsync(om => om.OrganizationId == organizationId && om.UserId == userId, ct);

        if (exists)
            throw new InvalidOperationException("User is already a member of this organization.");

        var member = new OrganizationMember
        {
            Id = Guid.NewGuid(),
            OrganizationId = organizationId,
            UserId = userId,
            Role = role,
            JoinedAt = DateTimeOffset.UtcNow
        };

        _db.OrganizationMembers.Add(member);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Added user {UserId} to organization {OrganizationId} as {Role}",
            userId, organizationId, role);

        return member;
    }

    /// <inheritdoc />
    public async Task RemoveMemberAsync(Guid organizationId, Guid userId, CancellationToken ct)
    {
        var members = await _db.OrganizationMembers
            .Where(om => om.OrganizationId == organizationId && om.UserId == userId)
            .ToListAsync(ct);

        if (members.Count == 0)
            throw new InvalidOperationException("User is not a member of this organization.");

        _db.OrganizationMembers.RemoveRange(members);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Removed user {UserId} from organization {OrganizationId}",
            userId, organizationId);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<OrganizationMember>> ListMembersAsync(
        Guid organizationId, int page, int pageSize, CancellationToken ct)
    {
        return await _db.OrganizationMembers
            .Include(om => om.User)
            .Where(om => om.OrganizationId == organizationId)
            .OrderBy(om => om.JoinedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<OrganizationMember?> GetMemberAsync(
        Guid organizationId, Guid userId, CancellationToken ct)
    {
        return await _db.OrganizationMembers
            .FirstOrDefaultAsync(om => om.OrganizationId == organizationId && om.UserId == userId, ct);
    }

    /// <summary>
    /// Generates a URL-friendly slug from a name.
    /// </summary>
    private static string GenerateSlug(string name)
    {
        string slug = name.ToLowerInvariant().Trim();
        slug = SlugInvalidChars().Replace(slug, "");
        slug = SlugWhitespace().Replace(slug, "-");
        slug = SlugMultipleDashes().Replace(slug, "-");
        return slug.Trim('-');
    }

    [GeneratedRegex(@"[^a-z0-9\s-]")]
    private static partial Regex SlugInvalidChars();

    [GeneratedRegex(@"\s+")]
    private static partial Regex SlugWhitespace();

    [GeneratedRegex(@"-{2,}")]
    private static partial Regex SlugMultipleDashes();
}
