using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// FAPI 2.0 Grant Management API implementation.
/// Manages grant lifecycle: creation, retrieval, updates, and revocation.
/// </summary>
public sealed class GrantManagementService : IGrantManagementService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<GrantManagementService> _logger;

    public GrantManagementService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ILogger<GrantManagementService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<Grant> CreateGrantAsync(
        Guid tenantId, Guid clientId, Guid userId, string scopes,
        string? authorizationDetailsJson, CancellationToken ct)
    {
        var grant = new Grant
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            ClientId = clientId,
            UserId = userId,
            Scopes = scopes,
            AuthorizationDetailsJson = authorizationDetailsJson,
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.Grants.Add(grant);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new Core.Events.DomainEvent(
            Guid.NewGuid(), EventType.GrantCreated, tenantId,
            ActorType.System, null, "Grant", grant.Id.ToString(),
            DateTimeOffset.UtcNow, null, null), ct);

        _logger.LogInformation("Grant {GrantId} created for client {ClientId}, user {UserId}",
            grant.Id, clientId, userId);

        return grant;
    }

    /// <inheritdoc />
    public async Task<Grant?> GetGrantAsync(Guid grantId, CancellationToken ct)
    {
        return await _db.Grants
            .AsNoTracking()
            .FirstOrDefaultAsync(g => g.Id == grantId && g.IsActive, ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Grant>> GetGrantsForUserAsync(Guid userId, Guid clientId, CancellationToken ct)
    {
        return await _db.Grants
            .AsNoTracking()
            .Where(g => g.UserId == userId && g.ClientId == clientId && g.IsActive)
            .OrderByDescending(g => g.CreatedAt)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<bool> RevokeGrantAsync(Guid grantId, CancellationToken ct)
    {
        Grant? grant = await _db.Grants.FirstOrDefaultAsync(g => g.Id == grantId && g.IsActive, ct);
        if (grant is null)
            return false;

        grant.IsActive = false;
        grant.RevokedAt = DateTimeOffset.UtcNow;
        grant.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new Core.Events.DomainEvent(
            Guid.NewGuid(), EventType.GrantRevoked, grant.TenantId,
            ActorType.System, null, "Grant", grantId.ToString(),
            DateTimeOffset.UtcNow, null, null), ct);

        _logger.LogInformation("Grant {GrantId} revoked", grantId);

        return true;
    }

    /// <inheritdoc />
    public async Task<Grant?> UpdateGrantAsync(
        Guid grantId, string? scopes, string? authorizationDetailsJson, CancellationToken ct)
    {
        Grant? grant = await _db.Grants.FirstOrDefaultAsync(g => g.Id == grantId && g.IsActive, ct);
        if (grant is null)
            return null;

        if (scopes is not null)
            grant.Scopes = scopes;
        if (authorizationDetailsJson is not null)
            grant.AuthorizationDetailsJson = authorizationDetailsJson;

        grant.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Grant {GrantId} updated", grantId);

        return grant;
    }
}
