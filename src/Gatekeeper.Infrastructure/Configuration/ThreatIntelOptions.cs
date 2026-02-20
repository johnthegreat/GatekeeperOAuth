namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration for threat intelligence service.
/// </summary>
public sealed class ThreatIntelOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "GATEKEEPER:ThreatIntel";

    /// <summary>Whether threat intel is enabled.</summary>
    public bool Enabled { get; set; }

    /// <summary>AbuseIPDB API key.</summary>
    public string? AbuseIpDbApiKey { get; set; }

    /// <summary>IPQualityScore API key.</summary>
    public string? IpQualityScoreApiKey { get; set; }

    /// <summary>Minimum threat score to trigger a block (0-100).</summary>
    public int BlockThreshold { get; set; } = 80;

    /// <summary>Credential stuffing: failed attempts threshold in window.</summary>
    public int CredentialStuffingThreshold { get; set; } = 10;

    /// <summary>Credential stuffing: detection window in minutes.</summary>
    public int CredentialStuffingWindowMinutes { get; set; } = 15;

    /// <summary>Credential stuffing: unique username threshold.</summary>
    public int CredentialStuffingUniqueUsernames { get; set; } = 5;

    /// <summary>Feed refresh interval in hours.</summary>
    public int FeedRefreshIntervalHours { get; set; } = 24;

    /// <summary>Entry TTL in days (0 = never expire).</summary>
    public int EntryTtlDays { get; set; } = 30;
}
