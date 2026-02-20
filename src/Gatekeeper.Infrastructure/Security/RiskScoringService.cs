using System.Text.Json;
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
/// Implements risk scoring for adaptive authentication by evaluating
/// multiple risk factors (login velocity, device reputation, IP reputation,
/// time anomaly, behavioural anomaly) and producing a weighted overall score.
/// </summary>
public sealed class RiskScoringService : IRiskScoringService
{
    private readonly GatekeeperDbContext _db;
    private readonly ITenantProvider _tenantProvider;
    private readonly IEventPublisher _eventPublisher;
    private readonly RiskScoringOptions _options;
    private readonly ILogger<RiskScoringService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="RiskScoringService"/>.
    /// </summary>
    public RiskScoringService(
        GatekeeperDbContext db,
        ITenantProvider tenantProvider,
        IEventPublisher eventPublisher,
        IOptions<RiskScoringOptions> options,
        ILogger<RiskScoringService> logger)
    {
        _db = db;
        _tenantProvider = tenantProvider;
        _eventPublisher = eventPublisher;
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<RiskAssessmentResponse> AssessRiskAsync(
        RiskAssessmentRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // Evaluate individual risk factors.
        var factors = new List<FactorScore>();

        int loginVelocityScore = await EvaluateLoginVelocityAsync(request.UserId, ct);
        factors.Add(new FactorScore
        {
            Factor = RiskFactorType.LoginVelocity.ToString(),
            Score = loginVelocityScore,
            Reason = loginVelocityScore > 0
                ? $"Elevated login frequency detected ({loginVelocityScore} risk)"
                : "Normal login frequency"
        });

        int deviceReputationScore = await EvaluateDeviceReputationAsync(
            request.UserId, request.UserAgent, ct);
        factors.Add(new FactorScore
        {
            Factor = RiskFactorType.DeviceReputation.ToString(),
            Score = deviceReputationScore,
            Reason = deviceReputationScore > 0
                ? "Unrecognised device or user-agent"
                : "Known device"
        });

        int ipReputationScore = await EvaluateIpReputationAsync(
            request.IpAddress, request.UserId, ct);
        factors.Add(new FactorScore
        {
            Factor = RiskFactorType.IpReputation.ToString(),
            Score = ipReputationScore,
            Reason = ipReputationScore > 0
                ? "IP address associated with multiple accounts"
                : "Clean IP address"
        });

        int timeAnomalyScore = await EvaluateTimeAnomalyAsync(request.UserId, ct);
        factors.Add(new FactorScore
        {
            Factor = RiskFactorType.TimeAnomaly.ToString(),
            Score = timeAnomalyScore,
            Reason = timeAnomalyScore > 0
                ? "Login outside usual hours"
                : "Login within usual hours"
        });

        // Calculate overall weighted score.
        // Weights: LoginVelocity=30%, DeviceReputation=25%, IpReputation=25%, TimeAnomaly=20%
        int overallScore = CalculateWeightedScore(
            loginVelocityScore, deviceReputationScore, ipReputationScore, timeAnomalyScore);

        // Clamp to [0, 100].
        overallScore = Math.Clamp(overallScore, 0, 100);

        RiskLevel level = MapToRiskLevel(overallScore);
        bool stepUpRequired = overallScore >= _options.StepUpThreshold;

        // Persist the assessment.
        var assessment = new RiskAssessment
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            UserId = request.UserId,
            Score = overallScore,
            Level = level,
            FactorScoresJson = JsonSerializer.Serialize(factors),
            IpAddress = request.IpAddress,
            UserAgent = request.UserAgent,
            StepUpRequired = stepUpRequired,
            StepUpCompleted = false,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.RiskAssessments.Add(assessment);
        await _db.SaveChangesAsync(ct);

        // Publish domain event.
        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.RiskAssessmentPerformed,
            TenantId: tenantId,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "User",
            TargetId: request.UserId?.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["assessment_id"] = assessment.Id,
                ["score"] = overallScore,
                ["level"] = level.ToString(),
                ["step_up_required"] = stepUpRequired
            }
        ), ct);

        _logger.LogInformation(
            "Risk assessment completed for user {UserId}: score={Score}, level={Level}, stepUp={StepUp}",
            request.UserId, overallScore, level, stepUpRequired);

        return new RiskAssessmentResponse
        {
            AssessmentId = assessment.Id,
            Score = overallScore,
            Level = level.ToString(),
            StepUpRequired = stepUpRequired,
            Factors = factors
        };
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<RiskAssessment>> ListRecentAssessmentsAsync(
        Guid tenantId, int page, int pageSize, CancellationToken ct)
    {
        int skip = (Math.Max(page, 1) - 1) * pageSize;
        int take = Math.Clamp(pageSize, 1, 100);

        return await _db.RiskAssessments
            .Where(r => r.TenantId == tenantId)
            .OrderByDescending(r => r.CreatedAt)
            .Skip(skip)
            .Take(take)
            .AsNoTracking()
            .ToListAsync(ct);
    }

    // ── Factor evaluation methods ────────────────────────────────

    /// <summary>
    /// Evaluates login velocity: how many login attempts has this user
    /// had in the last hour? More attempts = higher risk.
    /// </summary>
    private async Task<int> EvaluateLoginVelocityAsync(Guid? userId, CancellationToken ct)
    {
        if (userId is null)
            return 0;

        DateTimeOffset oneHourAgo = DateTimeOffset.UtcNow.AddHours(-1);

        int recentAttempts = await _db.LoginAttempts
            .Where(la => la.UserId == userId.Value && la.Timestamp >= oneHourAgo)
            .CountAsync(ct);

        return recentAttempts switch
        {
            > 10 => 60,
            > 5 => 30,
            > 3 => 10,
            _ => 0
        };
    }

    /// <summary>
    /// Evaluates device reputation: is the user-agent known for this user?
    /// A new, unrecognised device scores higher risk.
    /// </summary>
    private async Task<int> EvaluateDeviceReputationAsync(
        Guid? userId, string? userAgent, CancellationToken ct)
    {
        if (userId is null || string.IsNullOrWhiteSpace(userAgent))
            return 0;

        // Check if this user has any prior device fingerprint records with a matching user agent.
        bool knownDevice = await _db.DeviceFingerprints
            .AnyAsync(df => df.UserId == userId.Value && df.UserAgent == userAgent, ct);

        if (knownDevice)
            return 0;

        // If the user has no device fingerprints at all (new user), low risk.
        bool hasAnyDevice = await _db.DeviceFingerprints
            .AnyAsync(df => df.UserId == userId.Value, ct);

        return hasAnyDevice ? 20 : 5;
    }

    /// <summary>
    /// Evaluates IP reputation: is this IP associated with multiple distinct users?
    /// Shared IPs (e.g., corporate NAT) are normal, but a high count may
    /// indicate credential stuffing or proxy use.
    /// </summary>
    private async Task<int> EvaluateIpReputationAsync(
        string? ipAddress, Guid? userId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(ipAddress))
            return 0;

        DateTimeOffset cutoff = DateTimeOffset.UtcNow.AddDays(-7);

        int distinctUsers = await _db.LoginAttempts
            .Where(la => la.IpAddress == ipAddress && la.Timestamp >= cutoff)
            .Select(la => la.UserId)
            .Distinct()
            .CountAsync(ct);

        return distinctUsers switch
        {
            > 10 => 40,
            > 3 => 25,
            _ => 0
        };
    }

    /// <summary>
    /// Evaluates time-of-day anomaly: is the login happening outside the user's
    /// usual login hours (based on historical data)?
    /// </summary>
    private async Task<int> EvaluateTimeAnomalyAsync(Guid? userId, CancellationToken ct)
    {
        if (userId is null)
            return 0;

        DateTimeOffset thirtyDaysAgo = DateTimeOffset.UtcNow.AddDays(-30);

        // Get the hours this user typically logs in.
        List<int> loginHours = await _db.LoginAttempts
            .Where(la => la.UserId == userId.Value && la.Success && la.Timestamp >= thirtyDaysAgo)
            .Select(la => la.Timestamp.Hour)
            .ToListAsync(ct);

        // Not enough data to determine a pattern.
        if (loginHours.Count < 5)
            return 0;

        int currentHour = DateTimeOffset.UtcNow.Hour;

        // Check if the current hour falls within the user's typical login hours.
        int occurrencesAtThisHour = loginHours.Count(h => h == currentHour);
        double proportion = (double)occurrencesAtThisHour / loginHours.Count;

        // If the user has never logged in at this hour (or very rarely), flag it.
        if (proportion < 0.02)
            return 15;

        return 0;
    }

    // ── Scoring helpers ──────────────────────────────────────────

    /// <summary>
    /// Calculates a weighted average score from individual factor scores.
    /// Weights: LoginVelocity=30%, DeviceReputation=25%, IpReputation=25%, TimeAnomaly=20%.
    /// </summary>
    private static int CalculateWeightedScore(
        int loginVelocity, int deviceReputation, int ipReputation, int timeAnomaly)
    {
        double weighted =
            (loginVelocity * 0.30) +
            (deviceReputation * 0.25) +
            (ipReputation * 0.25) +
            (timeAnomaly * 0.20);

        return (int)Math.Round(weighted);
    }

    /// <summary>
    /// Maps a numeric score (0-100) to a <see cref="RiskLevel"/>.
    /// </summary>
    private RiskLevel MapToRiskLevel(int score)
    {
        if (score <= _options.LowThreshold)
            return RiskLevel.Low;
        if (score <= _options.MediumThreshold)
            return RiskLevel.Medium;
        if (score <= _options.HighThreshold)
            return RiskLevel.High;
        return RiskLevel.Critical;
    }
}
