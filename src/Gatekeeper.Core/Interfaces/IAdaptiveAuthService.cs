using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Provides adaptive authentication decisions based on risk scoring.
/// Determines when step-up authentication is required and records step-up completions.
/// </summary>
public interface IAdaptiveAuthService
{
    /// <summary>
    /// Evaluates whether step-up authentication is required for the given context.
    /// Internally performs a risk assessment and returns <c>true</c> if the
    /// risk score exceeds the configured step-up threshold.
    /// </summary>
    /// <param name="request">The risk assessment request containing context data.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns><c>true</c> if step-up authentication is required; otherwise <c>false</c>.</returns>
    Task<bool> RequiresStepUpAsync(RiskAssessmentRequest request, CancellationToken ct);

    /// <summary>
    /// Records that step-up authentication was completed for a given risk assessment.
    /// Updates the assessment record and publishes a StepUpAuthCompleted event.
    /// </summary>
    /// <param name="assessmentId">The unique identifier of the risk assessment.</param>
    /// <param name="ct">Cancellation token.</param>
    Task CompleteStepUpAsync(Guid assessmentId, CancellationToken ct);
}
