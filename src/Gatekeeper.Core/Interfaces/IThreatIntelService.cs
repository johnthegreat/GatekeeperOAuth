using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for threat intelligence feeds, IP reputation scoring, and credential stuffing detection.
/// </summary>
public interface IThreatIntelService
{
    /// <summary>Checks an IP address against threat intelligence feeds.</summary>
    Task<ThreatIntelResult> CheckIpAsync(string ipAddress, Guid tenantId, CancellationToken ct = default);

    /// <summary>Detects credential stuffing patterns for a given IP.</summary>
    Task<CredentialStuffingResult> DetectCredentialStuffingAsync(string ipAddress, Guid tenantId, CancellationToken ct = default);

    /// <summary>Gets the threat intelligence summary for admin dashboard.</summary>
    Task<ThreatIntelSummaryDto> GetSummaryAsync(Guid tenantId, CancellationToken ct = default);

    /// <summary>Adds or updates a threat intel entry.</summary>
    Task<ThreatIntelEntry> UpsertEntryAsync(ThreatIntelEntry entry, CancellationToken ct = default);

    /// <summary>Removes a threat intel entry.</summary>
    Task<bool> RemoveEntryAsync(Guid entryId, CancellationToken ct = default);

    /// <summary>Gets all blocked IPs.</summary>
    Task<List<ThreatIntelEntry>> GetBlocklistAsync(Guid tenantId, CancellationToken ct = default);

    /// <summary>Refreshes threat intel from external feeds.</summary>
    Task<int> RefreshFeedsAsync(Guid tenantId, CancellationToken ct = default);

    /// <summary>Gets entries by indicator type.</summary>
    Task<List<ThreatIntelEntry>> GetEntriesByTypeAsync(Guid tenantId, string indicatorType, int skip = 0, int take = 50, CancellationToken ct = default);
}
