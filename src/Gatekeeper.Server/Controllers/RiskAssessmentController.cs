using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Endpoints for adaptive authentication risk assessment.
/// Provides both a public risk assessment endpoint (for login flows)
/// and an admin endpoint to list recent risk assessment scores.
/// </summary>
[ApiController]
public sealed class RiskAssessmentController : ControllerBase
{
    private readonly IRiskScoringService _riskScoringService;
    private readonly IAdaptiveAuthService _adaptiveAuthService;
    private readonly ITenantProvider _tenantProvider;

    /// <summary>
    /// Initializes a new instance of <see cref="RiskAssessmentController"/>.
    /// </summary>
    public RiskAssessmentController(
        IRiskScoringService riskScoringService,
        IAdaptiveAuthService adaptiveAuthService,
        ITenantProvider tenantProvider)
    {
        _riskScoringService = riskScoringService;
        _adaptiveAuthService = adaptiveAuthService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>
    /// Performs a risk assessment for the current authentication context.
    /// Extracts IP address and User-Agent from the request if not provided
    /// in the request body.
    /// </summary>
    /// <param name="request">Optional request body with user ID and additional context.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Risk assessment response with score, level, and factor details.</returns>
    [HttpPost("api/v1/auth/risk/assess")]
    public async Task<IActionResult> AssessRisk(
        [FromBody] RiskAssessmentApiRequest? request,
        CancellationToken ct)
    {
        string? ipAddress = request?.IpAddress
            ?? HttpContext.Connection.RemoteIpAddress?.ToString();
        string? userAgent = request?.UserAgent
            ?? Request.Headers.UserAgent.FirstOrDefault();

        var assessmentRequest = new RiskAssessmentRequest
        {
            UserId = request?.UserId,
            IpAddress = ipAddress,
            UserAgent = userAgent,
            AdditionalContext = request?.AdditionalContext
        };

        RiskAssessmentResponse response = await _riskScoringService.AssessRiskAsync(
            assessmentRequest, ct);

        return Ok(new
        {
            assessment_id = response.AssessmentId,
            score = response.Score,
            level = response.Level,
            step_up_required = response.StepUpRequired,
            factors = response.Factors.Select(f => new
            {
                factor = f.Factor,
                score = f.Score,
                reason = f.Reason
            })
        });
    }

    /// <summary>
    /// Lists recent risk assessments for the current tenant.
    /// Admin-only endpoint (requires X-Api-Key header).
    /// </summary>
    /// <param name="page">Page number (1-based). Default: 1.</param>
    /// <param name="pageSize">Number of results per page. Default: 25.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpGet("api/v1/admin/risk/scores")]
    public async Task<IActionResult> ListRiskScores(
        [FromQuery] int page = 1,
        [FromQuery(Name = "page_size")] int pageSize = 25,
        CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        IReadOnlyList<RiskAssessment> assessments =
            await _riskScoringService.ListRecentAssessmentsAsync(tenantId, page, pageSize, ct);

        return Ok(new
        {
            page,
            page_size = pageSize,
            items = assessments.Select(a => new
            {
                id = a.Id,
                user_id = a.UserId,
                score = a.Score,
                level = a.Level.ToString(),
                ip_address = a.IpAddress,
                user_agent = a.UserAgent,
                step_up_required = a.StepUpRequired,
                step_up_completed = a.StepUpCompleted,
                created_at = a.CreatedAt
            })
        });
    }
}

/// <summary>
/// API request DTO for the risk assessment endpoint.
/// </summary>
public sealed record RiskAssessmentApiRequest
{
    /// <summary>User ID being assessed (optional for pre-auth).</summary>
    public Guid? UserId { get; init; }

    /// <summary>Client IP address override (auto-detected if omitted).</summary>
    public string? IpAddress { get; init; }

    /// <summary>User agent override (auto-detected if omitted).</summary>
    public string? UserAgent { get; init; }

    /// <summary>Additional context for risk evaluation.</summary>
    public IDictionary<string, string>? AdditionalContext { get; init; }
}
