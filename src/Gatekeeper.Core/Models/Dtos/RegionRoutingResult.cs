namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of region-aware request routing evaluation.
/// </summary>
public sealed record RegionRoutingResult(
    bool IsAllowed,
    string TargetRegion,
    string? Reason,
    DataResidencyRegion? PolicyRegion,
    bool IsFallback);
