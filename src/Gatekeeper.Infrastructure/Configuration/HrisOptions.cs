namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration for HRIS integration settings.
/// Bound from GATEKEEPER:Hris configuration section.
/// </summary>
public sealed class HrisOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "GATEKEEPER:Hris";

    /// <summary>Whether HRIS integration is enabled globally.</summary>
    public bool Enabled { get; set; }

    /// <summary>Default sync interval in minutes when not specified per-config (default 60).</summary>
    public int DefaultSyncIntervalMinutes { get; set; } = 60;

    /// <summary>Maximum number of users to process per sync batch.</summary>
    public int BatchSize { get; set; } = 100;

    /// <summary>HTTP timeout in seconds for HRIS API calls.</summary>
    public int HttpTimeoutSeconds { get; set; } = 30;
}
