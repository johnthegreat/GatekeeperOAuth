namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration options for the dynamic group background evaluation service.
/// Bound from the <c>GATEKEEPER:DynamicGroups</c> configuration section.
/// </summary>
public sealed class DynamicGroupOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "GATEKEEPER:DynamicGroups";

    /// <summary>
    /// Interval in minutes between automatic re-evaluation cycles.
    /// Defaults to 15 minutes.
    /// </summary>
    public int EvaluationIntervalMinutes { get; set; } = 15;
}
