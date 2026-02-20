namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration options for the risk scoring engine.
/// Bound from the <c>GATEKEEPER:RiskScoring</c> configuration section.
/// </summary>
public sealed class RiskScoringOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "GATEKEEPER:RiskScoring";

    /// <summary>Upper bound (inclusive) for Low risk level. Default: 25.</summary>
    public int LowThreshold { get; set; } = 25;

    /// <summary>Upper bound (inclusive) for Medium risk level. Default: 50.</summary>
    public int MediumThreshold { get; set; } = 50;

    /// <summary>Upper bound (inclusive) for High risk level. Default: 75.</summary>
    public int HighThreshold { get; set; } = 75;

    /// <summary>Score at or above which step-up authentication is required. Default: 50.</summary>
    public int StepUpThreshold { get; set; } = 50;

    /// <summary>Whether adaptive risk scoring is enabled. Default: true.</summary>
    public bool Enabled { get; set; } = true;
}
