using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// EF Core implementation of <see cref="IPolicyStore"/>.
/// Provides tenant-scoped CRUD for policy sets and policy rules.
/// </summary>
public sealed class PolicyStore : IPolicyStore
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<PolicyStore> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="PolicyStore"/>.
    /// </summary>
    public PolicyStore(GatekeeperDbContext db, ILogger<PolicyStore> logger)
    {
        _db = db;
        _logger = logger;
    }

    // ── Policy Rules ─────────────────────────────────────────────

    /// <inheritdoc />
    public async Task<PolicyRule> CreateRuleAsync(PolicyRule rule, CancellationToken ct)
    {
        rule.Id = Guid.NewGuid();
        rule.CreatedAt = DateTimeOffset.UtcNow;
        rule.UpdatedAt = DateTimeOffset.UtcNow;

        _db.PolicyRules.Add(rule);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created policy rule {RuleId} '{RuleName}' in tenant {TenantId}",
            rule.Id, rule.Name, rule.TenantId);

        return rule;
    }

    /// <inheritdoc />
    public async Task<PolicyRule> UpdateRuleAsync(PolicyRule rule, CancellationToken ct)
    {
        rule.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated policy rule {RuleId} '{RuleName}'", rule.Id, rule.Name);

        return rule;
    }

    /// <inheritdoc />
    public async Task DeleteRuleAsync(Guid ruleId, CancellationToken ct)
    {
        PolicyRule rule = await _db.PolicyRules.FindAsync(new object[] { ruleId }, ct)
            ?? throw new InvalidOperationException($"Policy rule '{ruleId}' not found.");

        _db.PolicyRules.Remove(rule);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted policy rule {RuleId}", ruleId);
    }

    /// <inheritdoc />
    public async Task<PolicyRule?> GetRuleByIdAsync(Guid ruleId, CancellationToken ct)
    {
        return await _db.PolicyRules
            .Include(r => r.PolicySet)
            .FirstOrDefaultAsync(r => r.Id == ruleId, ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<PolicyRule>> ListRulesAsync(Guid tenantId, int page, int pageSize, CancellationToken ct)
    {
        return await _db.PolicyRules
            .Where(r => r.TenantId == tenantId)
            .OrderBy(r => r.Priority)
            .ThenBy(r => r.Name)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<PolicyRule>> ListRulesByPolicySetAsync(Guid policySetId, CancellationToken ct)
    {
        return await _db.PolicyRules
            .Where(r => r.PolicySetId == policySetId)
            .OrderBy(r => r.Priority)
            .ThenBy(r => r.Name)
            .ToListAsync(ct);
    }

    // ── Policy Sets ──────────────────────────────────────────────

    /// <inheritdoc />
    public async Task<PolicySet> CreatePolicySetAsync(PolicySet policySet, CancellationToken ct)
    {
        policySet.Id = Guid.NewGuid();
        policySet.CreatedAt = DateTimeOffset.UtcNow;
        policySet.UpdatedAt = DateTimeOffset.UtcNow;

        _db.PolicySets.Add(policySet);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created policy set {PolicySetId} '{PolicySetName}' in tenant {TenantId}",
            policySet.Id, policySet.Name, policySet.TenantId);

        return policySet;
    }

    /// <inheritdoc />
    public async Task<PolicySet> UpdatePolicySetAsync(PolicySet policySet, CancellationToken ct)
    {
        policySet.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated policy set {PolicySetId} '{PolicySetName}'",
            policySet.Id, policySet.Name);

        return policySet;
    }

    /// <inheritdoc />
    public async Task DeletePolicySetAsync(Guid policySetId, CancellationToken ct)
    {
        PolicySet policySet = await _db.PolicySets
            .Include(ps => ps.Rules)
            .FirstOrDefaultAsync(ps => ps.Id == policySetId, ct)
            ?? throw new InvalidOperationException($"Policy set '{policySetId}' not found.");

        _db.PolicySets.Remove(policySet);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted policy set {PolicySetId}", policySetId);
    }

    /// <inheritdoc />
    public async Task<PolicySet?> GetPolicySetByIdAsync(Guid policySetId, CancellationToken ct)
    {
        return await _db.PolicySets
            .Include(ps => ps.Rules.OrderBy(r => r.Priority))
            .FirstOrDefaultAsync(ps => ps.Id == policySetId, ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<PolicySet>> ListPolicySetsAsync(Guid tenantId, int page, int pageSize, CancellationToken ct)
    {
        return await _db.PolicySets
            .Where(ps => ps.TenantId == tenantId)
            .Include(ps => ps.Rules.OrderBy(r => r.Priority))
            .OrderBy(ps => ps.Name)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<PolicySet>> GetActivePolicySetsAsync(Guid tenantId, CancellationToken ct)
    {
        return await _db.PolicySets
            .Where(ps => ps.TenantId == tenantId && ps.IsActive)
            .Include(ps => ps.Rules.Where(r => r.IsActive).OrderBy(r => r.Priority))
            .OrderBy(ps => ps.Name)
            .ToListAsync(ct);
    }
}
