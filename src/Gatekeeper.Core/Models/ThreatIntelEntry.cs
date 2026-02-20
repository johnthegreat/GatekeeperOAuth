namespace Gatekeeper.Core.Models;

/// <summary>
/// An entry in the threat intelligence database.
/// Represents a known malicious IP, credential breach, or other threat indicator.
/// </summary>
public sealed class ThreatIntelEntry
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this entry belongs to (Guid.Empty for global).</summary>
    public Guid TenantId { get; set; }

    /// <summary>Type of threat indicator (IP, Email, Domain, Credential).</summary>
    public string IndicatorType { get; set; } = string.Empty;

    /// <summary>The indicator value (IP address, email, domain, etc.).</summary>
    public string IndicatorValue { get; set; } = string.Empty;

    /// <summary>Threat score (0-100, higher = more dangerous).</summary>
    public int ThreatScore { get; set; }

    /// <summary>Source of the intelligence (AbuseIPDB, IPQualityScore, Internal, etc.).</summary>
    public string Source { get; set; } = string.Empty;

    /// <summary>Category of threat (Brute Force, Credential Stuffing, Bot, Tor Exit, VPN, etc.).</summary>
    public string? Category { get; set; }

    /// <summary>Whether this entry is on the blocklist.</summary>
    public bool IsBlocked { get; set; }

    /// <summary>When this entry was first reported.</summary>
    public DateTimeOffset FirstSeenAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>When this entry was last updated.</summary>
    public DateTimeOffset LastUpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>When this entry expires (null = never).</summary>
    public DateTimeOffset? ExpiresAt { get; set; }

    /// <summary>Additional metadata as JSON.</summary>
    public string? Metadata { get; set; }
}
