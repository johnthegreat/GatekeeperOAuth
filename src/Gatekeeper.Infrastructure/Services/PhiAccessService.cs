using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages PHI access controls including minimum necessary enforcement,
/// break-the-glass emergency access, BAA CRUD, and PHI access policy management.
/// </summary>
public sealed class PhiAccessService : IPhiAccessService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<PhiAccessService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="PhiAccessService"/>.
    /// </summary>
    public PhiAccessService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<PhiAccessService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<bool> CheckPhiAccessAsync(Guid userId, string resourceId, string accessPurpose, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.PhiAccessChecked, tenantId,
            ActorType.User, userId.ToString(), "PhiAccess", resourceId,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["access_purpose"] = accessPurpose,
                ["user_id"] = userId.ToString()
            }), ct);

        // Find active policies that match the purpose
        List<PhiAccessPolicy> policies = await _db.PhiAccessPolicies
            .AsNoTracking()
            .Where(p => p.TenantId == tenantId && p.IsActive)
            .ToListAsync(ct);

        // If no policies are configured, deny by default (fail-secure)
        if (policies.Count == 0)
        {
            _logger.LogWarning(
                "PHI access denied for user {UserId} — no active PHI access policies configured",
                userId);

            await PublishAccessDecisionAsync(EventType.PhiAccessDenied, tenantId, userId, resourceId, accessPurpose, "No active PHI access policies configured", ct);
            return false;
        }

        // Check if any policy permits this access purpose and resource
        bool permitted = policies.Any(p =>
            MatchesPurpose(p.AllowedPurpose, accessPurpose) &&
            MatchesResource(p.ResourcePattern, resourceId));

        if (permitted)
        {
            _logger.LogInformation(
                "PHI access granted for user {UserId} to resource {ResourceId} for purpose {Purpose}",
                userId, resourceId, accessPurpose);

            await PublishAccessDecisionAsync(EventType.PhiAccessGranted, tenantId, userId, resourceId, accessPurpose, "Access permitted by policy", ct);
        }
        else
        {
            _logger.LogWarning(
                "PHI access denied for user {UserId} to resource {ResourceId} — no matching policy for purpose {Purpose}",
                userId, resourceId, accessPurpose);

            await PublishAccessDecisionAsync(EventType.PhiAccessDenied, tenantId, userId, resourceId, accessPurpose, "No matching policy for purpose", ct);
        }

        return permitted;
    }

    /// <inheritdoc />
    public async Task<bool> BreakTheGlassAsync(Guid userId, string resourceId, string reason, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        _logger.LogWarning(
            "BREAK-THE-GLASS: User {UserId} invoked emergency PHI access to resource {ResourceId}. Reason: {Reason}",
            userId, resourceId, reason);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.BreakTheGlassAccess, tenantId,
            ActorType.User, userId.ToString(), "PhiAccess", resourceId,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["user_id"] = userId.ToString(),
                ["resource_id"] = resourceId,
                ["reason"] = reason,
                ["access_type"] = "break_the_glass",
                ["access_purpose"] = "EmergencyAccess"
            }), ct);

        return true;
    }

    // ── PHI Access Policy CRUD ───────────────────────────────────────

    /// <inheritdoc />
    public async Task<IReadOnlyList<PhiAccessPolicy>> GetPoliciesAsync(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        return await _db.PhiAccessPolicies
            .AsNoTracking()
            .Where(p => p.TenantId == tenantId)
            .OrderBy(p => p.CreatedAt)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<PhiAccessPolicy> CreatePolicyAsync(PhiAccessPolicy policy, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        policy.Id = Guid.NewGuid();
        policy.TenantId = tenantId;
        policy.CreatedAt = DateTime.UtcNow;
        policy.UpdatedAt = DateTime.UtcNow;

        _db.PhiAccessPolicies.Add(policy);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("PHI access policy {PolicyId} created: {PolicyName}", policy.Id, policy.Name);
        return policy;
    }

    /// <inheritdoc />
    public async Task<bool> DeletePolicyAsync(Guid policyId, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        PhiAccessPolicy? policy = await _db.PhiAccessPolicies
            .FirstOrDefaultAsync(p => p.Id == policyId && p.TenantId == tenantId, ct);

        if (policy is null)
            return false;

        _db.PhiAccessPolicies.Remove(policy);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("PHI access policy {PolicyId} deleted", policyId);
        return true;
    }

    // ── BAA CRUD ─────────────────────────────────────────────────────

    /// <inheritdoc />
    public async Task<IReadOnlyList<BusinessAssociateAgreement>> GetBaasAsync(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        return await _db.BusinessAssociateAgreements
            .AsNoTracking()
            .Where(b => b.TenantId == tenantId)
            .OrderByDescending(b => b.SignedDate)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<BusinessAssociateAgreement?> GetBaaAsync(Guid baaId, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        return await _db.BusinessAssociateAgreements
            .AsNoTracking()
            .FirstOrDefaultAsync(b => b.Id == baaId && b.TenantId == tenantId, ct);
    }

    /// <inheritdoc />
    public async Task<BusinessAssociateAgreement> CreateBaaAsync(BusinessAssociateAgreement baa, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        baa.Id = Guid.NewGuid();
        baa.TenantId = tenantId;
        baa.CreatedAt = DateTime.UtcNow;
        baa.UpdatedAt = DateTime.UtcNow;

        _db.BusinessAssociateAgreements.Add(baa);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.BaaCreated, tenantId,
            ActorType.System, null, nameof(BusinessAssociateAgreement), baa.Id.ToString(),
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["counterparty"] = baa.CounterpartyName
            }), ct);

        _logger.LogInformation("BAA {BaaId} created with counterparty {Counterparty}", baa.Id, baa.CounterpartyName);
        return baa;
    }

    /// <inheritdoc />
    public async Task<BusinessAssociateAgreement?> UpdateBaaAsync(BusinessAssociateAgreement baa, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        BusinessAssociateAgreement? existing = await _db.BusinessAssociateAgreements
            .FirstOrDefaultAsync(b => b.Id == baa.Id && b.TenantId == tenantId, ct);

        if (existing is null)
            return null;

        existing.CounterpartyName = baa.CounterpartyName;
        existing.OrganizationId = baa.OrganizationId;
        existing.SignedDate = baa.SignedDate;
        existing.ExpiresAt = baa.ExpiresAt;
        existing.DocumentUrl = baa.DocumentUrl;
        existing.Status = baa.Status;
        existing.UpdatedAt = DateTime.UtcNow;

        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.BaaUpdated, tenantId,
            ActorType.System, null, nameof(BusinessAssociateAgreement), baa.Id.ToString(),
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["counterparty"] = existing.CounterpartyName
            }), ct);

        _logger.LogInformation("BAA {BaaId} updated", baa.Id);
        return existing;
    }

    /// <inheritdoc />
    public async Task<bool> DeleteBaaAsync(Guid baaId, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        BusinessAssociateAgreement? baa = await _db.BusinessAssociateAgreements
            .FirstOrDefaultAsync(b => b.Id == baaId && b.TenantId == tenantId, ct);

        if (baa is null)
            return false;

        _db.BusinessAssociateAgreements.Remove(baa);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.BaaDeleted, tenantId,
            ActorType.System, null, nameof(BusinessAssociateAgreement), baaId.ToString(),
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["baa_id"] = baaId.ToString()
            }), ct);

        _logger.LogInformation("BAA {BaaId} deleted", baaId);
        return true;
    }

    // ── Private helpers ──────────────────────────────────────────────────

    private static bool MatchesPurpose(string allowedPurpose, string requestedPurpose)
    {
        return string.Equals(allowedPurpose, requestedPurpose, StringComparison.OrdinalIgnoreCase)
            || string.Equals(allowedPurpose, "*", StringComparison.Ordinal);
    }

    private static bool MatchesResource(string resourcePattern, string resourceId)
    {
        if (string.IsNullOrWhiteSpace(resourcePattern) || resourcePattern == "*")
            return true;

        // Check comma-separated patterns
        string[] patterns = resourcePattern.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return patterns.Any(p =>
            p == "*" ||
            string.Equals(p, resourceId, StringComparison.OrdinalIgnoreCase));
    }

    private async Task PublishAccessDecisionAsync(
        EventType eventType, Guid tenantId, Guid userId,
        string resourceId, string accessPurpose, string detail, CancellationToken ct)
    {
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(), eventType, tenantId,
            ActorType.User, userId.ToString(), "PhiAccess", resourceId,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["user_id"] = userId.ToString(),
                ["resource_id"] = resourceId,
                ["access_purpose"] = accessPurpose,
                ["detail"] = detail
            }), ct);
    }
}
