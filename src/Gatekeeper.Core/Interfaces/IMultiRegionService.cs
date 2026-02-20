using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for multi-region deployment management.
/// </summary>
public interface IMultiRegionService
{
    /// <summary>Evaluates region routing for a request.</summary>
    Task<RegionRoutingResult> EvaluateRoutingAsync(Guid tenantId, string requestRegion, CancellationToken ct = default);

    /// <summary>Gets the data residency policy for a tenant.</summary>
    Task<DataResidencyPolicy?> GetPolicyAsync(Guid tenantId, CancellationToken ct = default);

    /// <summary>Creates or updates a data residency policy.</summary>
    Task<DataResidencyPolicy> UpsertPolicyAsync(DataResidencyPolicy policy, CancellationToken ct = default);

    /// <summary>Deletes a data residency policy.</summary>
    Task<bool> DeletePolicyAsync(Guid policyId, CancellationToken ct = default);

    /// <summary>Gets health status of all known regions.</summary>
    Task<List<RegionHealth>> GetRegionHealthAsync(CancellationToken ct = default);

    /// <summary>Validates that a token can be used in the given region (cross-region token validation).</summary>
    Task<bool> ValidateTokenRegionAsync(Guid tenantId, string tokenRegion, string requestRegion, CancellationToken ct = default);
}
