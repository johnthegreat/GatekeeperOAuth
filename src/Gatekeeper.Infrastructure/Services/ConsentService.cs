using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages user consent grants to OAuth clients.
/// </summary>
public sealed class ConsentService : IConsentService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<ConsentService> _logger;

    public ConsentService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<ConsentService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<Consent?> GetConsentAsync(Guid userId, Guid clientId, CancellationToken ct)
    {
        return await _db.Consents
            .FirstOrDefaultAsync(c => c.UserId == userId
                && c.ClientId == clientId
                && c.RevokedAt == null, ct);
    }

    /// <inheritdoc />
    public async Task<Consent> GrantConsentAsync(
        Guid userId, Guid clientId, IEnumerable<string> scopes, CancellationToken ct)
    {
        // Check for existing consent and update if found
        Consent? existing = await GetConsentAsync(userId, clientId, ct);
        if (existing is not null)
        {
            existing.GrantedScopes = string.Join(" ", scopes);
            existing.UpdatedAt = DateTimeOffset.UtcNow;
            await _db.SaveChangesAsync(ct);
            return existing;
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        DateTimeOffset now = DateTimeOffset.UtcNow;

        var consent = new Consent
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            UserId = userId,
            ClientId = clientId,
            GrantedScopes = string.Join(" ", scopes),
            CreatedAt = now,
            UpdatedAt = now
        };

        _db.Consents.Add(consent);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ConsentGranted,
            tenantId,
            ActorType.User,
            userId.ToString(),
            "Consent",
            consent.Id.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["client_id"] = clientId.ToString(),
                ["scopes"] = consent.GrantedScopes
            }), ct);

        _logger.LogInformation("User {UserId} granted consent to client {ClientId}", userId, clientId);

        return consent;
    }

    /// <inheritdoc />
    public async Task<Consent> UpdateConsentAsync(
        Guid consentId, IEnumerable<string> scopes, CancellationToken ct)
    {
        Consent consent = await _db.Consents.FindAsync([consentId], ct)
            ?? throw new InvalidOperationException("Consent not found.");

        consent.GrantedScopes = string.Join(" ", scopes);
        consent.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        return consent;
    }

    /// <inheritdoc />
    public async Task RevokeConsentAsync(Guid userId, Guid clientId, CancellationToken ct)
    {
        var consents = await _db.Consents
            .Where(c => c.UserId == userId && c.ClientId == clientId && c.RevokedAt == null)
            .ToListAsync(ct);

        foreach (var consent in consents)
            consent.RevokedAt = DateTimeOffset.UtcNow;

        int updated = await _db.SaveChangesAsync(ct);

        if (updated > 0)
        {
            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.ConsentRevoked,
                tenantId,
                ActorType.User,
                userId.ToString(),
                "Consent",
                null,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object>
                {
                    ["client_id"] = clientId.ToString()
                }), ct);

            _logger.LogInformation("User {UserId} revoked consent from client {ClientId}",
                userId, clientId);
        }
    }

    /// <inheritdoc />
    public async Task<bool> HasConsentForScopesAsync(
        Guid userId, Guid clientId, IEnumerable<string> scopes, CancellationToken ct)
    {
        Consent? consent = await GetConsentAsync(userId, clientId, ct);
        if (consent is null)
            return false;

        var grantedScopes = consent.GrantedScopes
            .Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .ToHashSet();

        return scopes.All(s => grantedScopes.Contains(s));
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Consent>> ListUserConsentsAsync(Guid userId, CancellationToken ct)
    {
        return await _db.Consents
            .Include(c => c.Client)
            .Where(c => c.UserId == userId)
            .OrderByDescending(c => c.CreatedAt)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task RevokeConsentByIdAsync(Guid consentId, bool revokeTokens, CancellationToken ct)
    {
        Consent? consent = await _db.Consents.FirstOrDefaultAsync(c => c.Id == consentId, ct)
            ?? throw new InvalidOperationException("Consent not found.");

        if (consent.RevokedAt.HasValue)
            return; // Already revoked

        consent.RevokedAt = DateTimeOffset.UtcNow;
        consent.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        if (revokeTokens)
        {
            // Cascade revoke all refresh tokens for this user-client pair
            List<RefreshToken> tokens = await _db.RefreshTokens
                .Where(rt => rt.UserId == consent.UserId && rt.ClientId == consent.ClientId && rt.RevokedAt == null)
                .ToListAsync(ct);

            foreach (RefreshToken token in tokens)
            {
                token.RevokedAt = DateTimeOffset.UtcNow;
            }

            await _db.SaveChangesAsync(ct);

            _logger.LogInformation(
                "Revoked {Count} refresh tokens for user {UserId} and client {ClientId}",
                tokens.Count, consent.UserId, consent.ClientId);
        }

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.ConsentRevoked,
            consent.TenantId,
            ActorType.User,
            consent.UserId.ToString(),
            "Consent",
            consentId.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["client_id"] = consent.ClientId,
                ["revoked_tokens"] = revokeTokens
            }), ct);

        _logger.LogInformation("Revoked consent {ConsentId} (revokeTokens={RevokeTokens})",
            consentId, revokeTokens);
    }
}
