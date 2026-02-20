namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Summary of threat intelligence data for the admin dashboard.
/// </summary>
public sealed record ThreatIntelSummaryDto(
    int TotalEntries,
    int BlockedIps,
    int ActiveThreats,
    int CredentialStuffingAttempts,
    int HighThreatCount,
    DateTimeOffset? LastFeedUpdate,
    Dictionary<string, int> ThreatsByCategory,
    Dictionary<string, int> ThreatsBySource);
