namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration options for inactive user detection.
/// Bound from the <c>GATEKEEPER:InactiveUsers</c> configuration section.
/// </summary>
public sealed class InactiveUserOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "GATEKEEPER:InactiveUsers";

    /// <summary>
    /// Default number of days of inactivity before a user is considered inactive.
    /// Default: 90 days.
    /// </summary>
    public int DefaultThresholdDays { get; set; } = 90;
}
