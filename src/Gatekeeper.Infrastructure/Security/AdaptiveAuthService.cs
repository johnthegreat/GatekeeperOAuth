using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Configuration;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Provides adaptive authentication decisions based on risk scoring.
/// Determines when step-up authentication is required and records completions.
/// </summary>
public sealed class AdaptiveAuthService : IAdaptiveAuthService
{
    private readonly IRiskScoringService _riskScoringService;
    private readonly GatekeeperDbContext _db;
    private readonly ITenantProvider _tenantProvider;
    private readonly IEventPublisher _eventPublisher;
    private readonly RiskScoringOptions _options;
    private readonly ILogger<AdaptiveAuthService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="AdaptiveAuthService"/>.
    /// </summary>
    public AdaptiveAuthService(
        IRiskScoringService riskScoringService,
        GatekeeperDbContext db,
        ITenantProvider tenantProvider,
        IEventPublisher eventPublisher,
        IOptions<RiskScoringOptions> options,
        ILogger<AdaptiveAuthService> logger)
    {
        _riskScoringService = riskScoringService;
        _db = db;
        _tenantProvider = tenantProvider;
        _eventPublisher = eventPublisher;
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<bool> RequiresStepUpAsync(
        RiskAssessmentRequest request, CancellationToken ct)
    {
        RiskAssessmentResponse assessment = await _riskScoringService.AssessRiskAsync(request, ct);

        if (!assessment.StepUpRequired)
        {
            _logger.LogDebug(
                "Step-up not required for user {UserId}: score={Score}, level={Level}",
                request.UserId, assessment.Score, assessment.Level);
            return false;
        }

        // Publish StepUpAuthRequired event.
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.StepUpAuthRequired,
            TenantId: tenantId,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "User",
            TargetId: request.UserId?.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["assessment_id"] = assessment.AssessmentId,
                ["score"] = assessment.Score,
                ["level"] = assessment.Level,
                ["threshold"] = _options.StepUpThreshold
            }
        ), ct);

        _logger.LogInformation(
            "Step-up authentication required for user {UserId}: score={Score} >= threshold={Threshold}",
            request.UserId, assessment.Score, _options.StepUpThreshold);

        return true;
    }

    /// <inheritdoc />
    public async Task CompleteStepUpAsync(Guid assessmentId, CancellationToken ct)
    {
        RiskAssessment? assessment = await _db.RiskAssessments
            .FirstOrDefaultAsync(r => r.Id == assessmentId, ct);

        if (assessment is null)
        {
            _logger.LogWarning("Step-up completion requested for non-existent assessment {Id}", assessmentId);
            return;
        }

        assessment.StepUpCompleted = true;
        await _db.SaveChangesAsync(ct);

        // Publish StepUpAuthCompleted event.
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.StepUpAuthCompleted,
            TenantId: tenantId,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "User",
            TargetId: assessment.UserId?.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["assessment_id"] = assessmentId,
                ["score"] = assessment.Score,
                ["level"] = assessment.Level.ToString()
            }
        ), ct);

        _logger.LogInformation(
            "Step-up authentication completed for assessment {Id}, user {UserId}",
            assessmentId, assessment.UserId);
    }
}
