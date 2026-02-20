using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Performs risk scoring for adaptive authentication.
/// Evaluates multiple risk factors and produces an overall risk assessment.
/// </summary>
public interface IRiskScoringService
{
    /// <summary>
    /// Performs a risk assessment for the given authentication context.
    /// Evaluates multiple factors (login velocity, device reputation, IP reputation, etc.)
    /// and produces a weighted overall score.
    /// </summary>
    /// <param name="request">The risk assessment request containing context data.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The risk assessment response with score, level, and factor details.</returns>
    Task<RiskAssessmentResponse> AssessRiskAsync(RiskAssessmentRequest request, CancellationToken ct);

    /// <summary>
    /// Lists recent risk assessments for a tenant with pagination.
    /// </summary>
    /// <param name="tenantId">The tenant identifier to filter by.</param>
    /// <param name="page">Page number (1-based).</param>
    /// <param name="pageSize">Number of results per page.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A read-only list of risk assessment records.</returns>
    Task<IReadOnlyList<RiskAssessment>> ListRecentAssessmentsAsync(
        Guid tenantId, int page, int pageSize, CancellationToken ct);
}
