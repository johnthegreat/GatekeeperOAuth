using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Configuration;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Multi-region deployment service with data residency enforcement and region routing.
/// </summary>
public sealed class MultiRegionService : IMultiRegionService
{
    private readonly GatekeeperDbContext _db;
    private readonly MultiRegionOptions _options;
    private readonly ILogger<MultiRegionService> _logger;

    public MultiRegionService(
        GatekeeperDbContext db,
        IOptions<MultiRegionOptions> options,
        ILogger<MultiRegionService> logger)
    {
        _db = db;
        _options = options.Value;
        _logger = logger;
    }

    public async Task<RegionRoutingResult> EvaluateRoutingAsync(Guid tenantId, string requestRegion, CancellationToken ct = default)
    {
        var policy = await _db.Set<DataResidencyPolicy>()
            .FirstOrDefaultAsync(p => p.TenantId == tenantId && p.IsActive, ct);

        if (policy is null)
        {
            // No policy = allow all regions
            return new RegionRoutingResult(true, requestRegion, "No data residency policy", null, false);
        }

        // Check if request region is blocked
        var blockedRegions = policy.BlockedRegions
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        if (blockedRegions.Any(r => r.Equals(requestRegion, StringComparison.OrdinalIgnoreCase)))
        {
            if (policy.EnforceStrict)
            {
                return new RegionRoutingResult(false, requestRegion,
                    $"Region {requestRegion} is blocked by data residency policy",
                    policy.PrimaryRegion, false);
            }

            // Non-strict: redirect to primary
            return new RegionRoutingResult(true, policy.PrimaryRegion.ToString(),
                $"Redirected from blocked region {requestRegion} to primary",
                policy.PrimaryRegion, true);
        }

        // Check if region is in allowed list
        var allowedRegions = policy.AllowedRegions
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        if (allowedRegions.Length > 0 &&
            !allowedRegions.Any(r => r.Equals(requestRegion, StringComparison.OrdinalIgnoreCase)))
        {
            if (policy.EnforceStrict)
            {
                return new RegionRoutingResult(false, requestRegion,
                    $"Region {requestRegion} not in allowed regions",
                    policy.PrimaryRegion, false);
            }

            return new RegionRoutingResult(true, policy.PrimaryRegion.ToString(),
                $"Redirected to primary region from {requestRegion}",
                policy.PrimaryRegion, true);
        }

        return new RegionRoutingResult(true, requestRegion, "Region allowed", policy.PrimaryRegion, false);
    }

    public async Task<DataResidencyPolicy?> GetPolicyAsync(Guid tenantId, CancellationToken ct = default)
    {
        return await _db.Set<DataResidencyPolicy>()
            .FirstOrDefaultAsync(p => p.TenantId == tenantId, ct);
    }

    public async Task<DataResidencyPolicy> UpsertPolicyAsync(DataResidencyPolicy policy, CancellationToken ct = default)
    {
        var existing = await _db.Set<DataResidencyPolicy>()
            .FirstOrDefaultAsync(p => p.TenantId == policy.TenantId, ct);

        if (existing is not null)
        {
            existing.PrimaryRegion = policy.PrimaryRegion;
            existing.AllowedRegions = policy.AllowedRegions;
            existing.BlockedRegions = policy.BlockedRegions;
            existing.EnforceStrict = policy.EnforceStrict;
            existing.IsActive = policy.IsActive;
            existing.UpdatedAt = DateTimeOffset.UtcNow;
            await _db.SaveChangesAsync(ct);
            return existing;
        }

        policy.Id = Guid.NewGuid();
        policy.CreatedAt = DateTimeOffset.UtcNow;
        _db.Set<DataResidencyPolicy>().Add(policy);
        await _db.SaveChangesAsync(ct);
        return policy;
    }

    public async Task<bool> DeletePolicyAsync(Guid policyId, CancellationToken ct = default)
    {
        var policy = await _db.Set<DataResidencyPolicy>()
            .FirstOrDefaultAsync(p => p.Id == policyId, ct);

        if (policy is null) return false;

        _db.Set<DataResidencyPolicy>().Remove(policy);
        await _db.SaveChangesAsync(ct);
        return true;
    }

    public Task<List<RegionHealth>> GetRegionHealthAsync(CancellationToken ct = default)
    {
        // Return health based on known regions configuration
        var health = _options.KnownRegions.Select(r => new RegionHealth
        {
            Region = r,
            IsHealthy = true,
            LatencyMs = r == _options.CurrentRegion ? 1 : 50,
            LastCheckedAt = DateTimeOffset.UtcNow,
            StatusMessage = r == _options.CurrentRegion ? "Local region" : "Healthy"
        }).ToList();

        return Task.FromResult(health);
    }

    public async Task<bool> ValidateTokenRegionAsync(Guid tenantId, string tokenRegion, string requestRegion, CancellationToken ct = default)
    {
        if (!_options.Enabled) return true;
        if (_options.AllowCrossRegionTokens) return true;
        if (tokenRegion.Equals(requestRegion, StringComparison.OrdinalIgnoreCase)) return true;

        // Check if policy allows cross-region tokens
        var policy = await _db.Set<DataResidencyPolicy>()
            .FirstOrDefaultAsync(p => p.TenantId == tenantId && p.IsActive, ct);

        if (policy is null) return true;

        // If strict enforcement, tokens from other regions are invalid
        return !policy.EnforceStrict;
    }
}
