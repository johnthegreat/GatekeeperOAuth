namespace Gatekeeper.Core.Constants;

/// <summary>Types of risk factors evaluated during authentication.</summary>
public enum RiskFactorType
{
    /// <summary>Geographic location analysis.</summary>
    GeoLocation,

    /// <summary>Device reputation and fingerprint analysis.</summary>
    DeviceReputation,

    /// <summary>Login frequency and velocity analysis.</summary>
    LoginVelocity,

    /// <summary>Impossible travel detection.</summary>
    ImpossibleTravel,

    /// <summary>Behavioral anomaly detection.</summary>
    BehavioralAnomaly,

    /// <summary>IP reputation analysis.</summary>
    IpReputation,

    /// <summary>Time-of-day anomaly.</summary>
    TimeAnomaly
}
