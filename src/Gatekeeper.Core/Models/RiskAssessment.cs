using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Records a risk assessment performed during authentication.
/// </summary>
public sealed class RiskAssessment
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant ID.</summary>
    public Guid TenantId { get; set; }

    /// <summary>User being assessed (nullable for pre-auth).</summary>
    public Guid? UserId { get; set; }

    /// <summary>Overall risk score (0-100).</summary>
    public int Score { get; set; }

    /// <summary>Determined risk level.</summary>
    public RiskLevel Level { get; set; }

    /// <summary>JSON array of individual factor scores.</summary>
    public string FactorScoresJson { get; set; } = "[]";

    /// <summary>Client IP address.</summary>
    public string? IpAddress { get; set; }

    /// <summary>User agent string.</summary>
    public string? UserAgent { get; set; }

    /// <summary>Whether step-up auth was triggered.</summary>
    public bool StepUpRequired { get; set; }

    /// <summary>Whether step-up auth was completed.</summary>
    public bool StepUpCompleted { get; set; }

    /// <summary>Timestamp of assessment.</summary>
    public DateTimeOffset CreatedAt { get; set; }
}
