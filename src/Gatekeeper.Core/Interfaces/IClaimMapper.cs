using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Maps provider-specific claims to Gatekeeper's internal claim format.
/// </summary>
public interface IClaimMapper
{
    /// <summary>
    /// Provider name this mapper handles (e.g. "planning_center", "google", "default").
    /// </summary>
    string ProviderName { get; }

    /// <summary>
    /// Transforms raw external claims into standardized internal claims.
    /// </summary>
    MappedClaims MapClaims(IDictionary<string, object> rawClaims);
}
