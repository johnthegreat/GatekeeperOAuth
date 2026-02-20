namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Request DTO for performing a risk assessment during authentication.
/// </summary>
public sealed record RiskAssessmentRequest
{
    /// <summary>User ID being assessed (nullable for pre-auth).</summary>
    public Guid? UserId { get; init; }

    /// <summary>Client IP address.</summary>
    public string? IpAddress { get; init; }

    /// <summary>User agent string.</summary>
    public string? UserAgent { get; init; }

    /// <summary>Additional context for risk evaluation.</summary>
    public IDictionary<string, string>? AdditionalContext { get; init; }
}

/// <summary>
/// Response DTO for a completed risk assessment.
/// </summary>
public sealed record RiskAssessmentResponse
{
    /// <summary>Unique identifier of the assessment record.</summary>
    public Guid AssessmentId { get; init; }

    /// <summary>Overall risk score (0-100).</summary>
    public int Score { get; init; }

    /// <summary>Determined risk level (Low, Medium, High, Critical).</summary>
    public string Level { get; init; } = string.Empty;

    /// <summary>Whether step-up authentication is required.</summary>
    public bool StepUpRequired { get; init; }

    /// <summary>Individual factor scores contributing to the overall score.</summary>
    public IReadOnlyList<FactorScore> Factors { get; init; } = [];
}

/// <summary>
/// Individual risk factor score within a risk assessment.
/// </summary>
public sealed record FactorScore
{
    /// <summary>Name of the risk factor.</summary>
    public string Factor { get; init; } = string.Empty;

    /// <summary>Score for this factor (0-100).</summary>
    public int Score { get; init; }

    /// <summary>Human-readable reason for the score.</summary>
    public string? Reason { get; init; }
}
