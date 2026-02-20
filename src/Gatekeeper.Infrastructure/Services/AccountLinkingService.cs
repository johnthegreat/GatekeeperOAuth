using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Service for linking and managing external identity provider accounts.
/// </summary>
public sealed class AccountLinkingService : IAccountLinkingService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<AccountLinkingService> _logger;

    public AccountLinkingService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<AccountLinkingService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<UserExternalId> LinkAccountAsync(
        Guid userId,
        Guid identityProviderId,
        string externalSubject,
        string? externalEmail,
        string? externalDisplayName,
        CancellationToken ct = default)
    {
        // Verify user exists
        User? user = await _db.Users
            .Include(u => u.ExternalIds)
            .FirstOrDefaultAsync(u => u.Id == userId, ct);

        if (user is null)
        {
            throw new InvalidOperationException($"User {userId} not found");
        }

        // Verify identity provider exists
        IdentityProvider? provider = await _db.IdentityProviders
            .FirstOrDefaultAsync(p => p.Id == identityProviderId, ct);

        if (provider is null)
        {
            throw new InvalidOperationException($"Identity provider {identityProviderId} not found");
        }

        // Check for existing linkage to this user
        bool alreadyLinkedToUser = user.ExternalIds.Any(e =>
            e.IdentityProviderId == identityProviderId
            && e.ExternalSubject == externalSubject);

        if (alreadyLinkedToUser)
        {
            throw new InvalidOperationException(
                $"External account {externalSubject} from provider {provider.Name} is already linked to this user");
        }

        // Check if this external account is linked to a different user
        UserExternalId? existingLink = await _db.UserExternalIds
            .FirstOrDefaultAsync(e =>
                e.IdentityProviderId == identityProviderId
                && e.ExternalSubject == externalSubject, ct);

        if (existingLink is not null && existingLink.UserId != userId)
        {
            throw new InvalidOperationException(
                $"External account {externalSubject} from provider {provider.Name} is already linked to a different user");
        }

        // Create the linkage
        var link = new UserExternalId
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            IdentityProviderId = identityProviderId,
            ExternalSubject = externalSubject,
            ExternalEmail = externalEmail,
            ExternalDisplayName = externalDisplayName,
            LinkedAt = DateTimeOffset.UtcNow,
            LastUsedAt = null // Not yet used for authentication
        };

        _db.UserExternalIds.Add(link);
        await _db.SaveChangesAsync(ct);

        // Publish event
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ExternalIdpAccountLinked,
            _tenantProvider.GetCurrentTenantId(),
            ActorType.User,
            userId.ToString(),
            "User",
            userId.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["provider_id"] = identityProviderId.ToString(),
                ["provider_name"] = provider.Name,
                ["external_subject"] = externalSubject,
                ["link_id"] = link.Id.ToString()
            }), ct);

        _logger.LogInformation(
            "Linked external account {ExternalSubject} from provider {Provider} to user {UserId}",
            externalSubject, provider.Name, userId);

        return link;
    }

    /// <inheritdoc />
    public async Task UnlinkAccountAsync(Guid userId, Guid externalIdLinkId, CancellationToken ct = default)
    {
        // Find the linkage
        UserExternalId? link = await _db.UserExternalIds
            .Include(e => e.IdentityProvider)
            .FirstOrDefaultAsync(e => e.Id == externalIdLinkId && e.UserId == userId, ct);

        if (link is null)
        {
            throw new InvalidOperationException($"External account linkage {externalIdLinkId} not found for user {userId}");
        }

        // Safety check: Prevent orphaning the user
        // A user must have at least one way to authenticate (password OR at least one external link remaining)
        int remainingLinksCount = await _db.UserExternalIds
            .CountAsync(e => e.UserId == userId && e.Id != externalIdLinkId, ct);

        bool hasPassword = await UserHasPasswordAsync(userId, ct);

        if (remainingLinksCount == 0 && !hasPassword)
        {
            throw new InvalidOperationException(
                "Cannot unlink the last external account when user has no password. " +
                "User would be locked out. Please set a password first.");
        }

        // Remove the linkage
        _db.UserExternalIds.Remove(link);
        await _db.SaveChangesAsync(ct);

        // Publish event
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ExternalIdpAccountUnlinked,
            _tenantProvider.GetCurrentTenantId(),
            ActorType.User,
            userId.ToString(),
            "User",
            userId.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["provider_id"] = link.IdentityProviderId.ToString(),
                ["provider_name"] = link.IdentityProvider.Name,
                ["external_subject"] = link.ExternalSubject,
                ["link_id"] = externalIdLinkId.ToString()
            }), ct);

        _logger.LogInformation(
            "Unlinked external account {ExternalSubject} from provider {Provider} for user {UserId}",
            link.ExternalSubject, link.IdentityProvider.Name, userId);
    }

    /// <inheritdoc />
    public async Task<List<UserExternalId>> GetLinkedAccountsAsync(Guid userId, CancellationToken ct = default)
    {
        return await _db.UserExternalIds
            .Include(e => e.IdentityProvider)
            .Where(e => e.UserId == userId)
            .OrderBy(e => e.LinkedAt)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<bool> UserHasPasswordAsync(Guid userId, CancellationToken ct = default)
    {
        return await _db.UserCredentials
            .AnyAsync(c => c.UserId == userId && c.CredentialType == CredentialType.Password, ct);
    }

    /// <inheritdoc />
    public async Task<User?> FindUserByExternalIdAsync(
        Guid identityProviderId,
        string externalSubject,
        CancellationToken ct = default)
    {
        UserExternalId? link = await _db.UserExternalIds
            .Include(e => e.User)
            .FirstOrDefaultAsync(e =>
                e.IdentityProviderId == identityProviderId
                && e.ExternalSubject == externalSubject, ct);

        return link?.User;
    }
}
