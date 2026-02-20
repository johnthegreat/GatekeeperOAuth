namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of a threat intelligence check for an IP or indicator.
/// </summary>
public sealed record ThreatIntelResult(
    bool IsThreat,
    int ThreatScore,
    bool IsBlocked,
    string? Category,
    string? Source,
    List<string>? MatchedIndicators);
