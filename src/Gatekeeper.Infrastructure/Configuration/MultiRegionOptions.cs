namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration for multi-region deployment.
/// </summary>
public sealed class MultiRegionOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "GATEKEEPER:MultiRegion";

    /// <summary>Whether multi-region deployment is enabled.</summary>
    public bool Enabled { get; set; }

    /// <summary>Current region identifier.</summary>
    public string CurrentRegion { get; set; } = "us-east-1";

    /// <summary>List of all known region identifiers.</summary>
    public List<string> KnownRegions { get; set; } = ["us-east-1"];

    /// <summary>Whether to enforce data residency policies strictly.</summary>
    public bool EnforceDataResidency { get; set; }

    /// <summary>Whether cross-region token validation is enabled.</summary>
    public bool AllowCrossRegionTokens { get; set; } = true;

    /// <summary>Region health check interval in seconds.</summary>
    public int HealthCheckIntervalSeconds { get; set; } = 60;
}
