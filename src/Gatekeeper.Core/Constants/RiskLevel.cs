namespace Gatekeeper.Core.Constants;

/// <summary>Risk levels for adaptive authentication.</summary>
public enum RiskLevel
{
    /// <summary>Low risk — normal authentication.</summary>
    Low,

    /// <summary>Medium risk — may prompt for additional verification.</summary>
    Medium,

    /// <summary>High risk — requires step-up authentication.</summary>
    High,

    /// <summary>Critical risk — access denied or admin review required.</summary>
    Critical
}
