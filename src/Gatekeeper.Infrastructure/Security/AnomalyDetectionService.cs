using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Detects login anomalies for account takeover prevention.
/// Simplified implementation for Phase 3 - production would use proper geolocation service.
/// </summary>
public sealed class AnomalyDetectionService : IAnomalyDetectionService
{
    private readonly GatekeeperDbContext _db;
    private readonly int _suspiciousLoginThresholdHours;
    private readonly SuspiciousLoginAction _defaultAction;
    private readonly ILogger<AnomalyDetectionService> _logger;

    public AnomalyDetectionService(
        GatekeeperDbContext db,
        int suspiciousLoginThresholdHours,
        SuspiciousLoginAction defaultAction,
        ILogger<AnomalyDetectionService> logger)
    {
        _db = db;
        _suspiciousLoginThresholdHours = suspiciousLoginThresholdHours;
        _defaultAction = defaultAction;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<AnomalyDetectionResult> RecordAndDetectAsync(
        Guid userId,
        string? ipAddress,
        string? userAgent,
        string? deviceFingerprint,
        bool success,
        CancellationToken ct)
    {
        // Record the attempt
        var attempt = new LoginAttempt
        {
            Id = Guid.NewGuid(),
            TenantId = Guid.Empty, // TODO: Get from ITenantProvider
            UserId = userId,
            IpAddress = ipAddress,
            UserAgent = userAgent,
            DeviceFingerprint = deviceFingerprint,
            Success = success,
            Timestamp = DateTimeOffset.UtcNow,
            Suspicious = false
        };

        _db.LoginAttempts.Add(attempt);

        // Only run detection on successful logins
        if (!success)
        {
            await _db.SaveChangesAsync(ct);
            return new AnomalyDetectionResult
            {
                IsSuspicious = false,
                Action = SuspiciousLoginAction.Allow
            };
        }

        // Get recent successful logins for this user
        var recentLogins = await _db.LoginAttempts
            .Where(la => la.UserId == userId && la.Success)
            .OrderByDescending(la => la.Timestamp)
            .Take(10)
            .ToListAsync(ct);

        // Detect anomalies
        AnomalyDetectionResult result = DetectAnomalies(attempt, recentLogins);

        // Update attempt with detection results
        attempt.Suspicious = result.IsSuspicious;
        attempt.SuspicionReason = result.Reason;

        await _db.SaveChangesAsync(ct);

        if (result.IsSuspicious)
        {
            _logger.LogWarning(
                "Suspicious login detected for user {UserId} from IP {IpAddress}: {Reason}",
                userId, ipAddress, result.Reason);
        }

        return result;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<LoginAttempt>> GetRecentAttemptsAsync(
        Guid userId,
        int limit,
        CancellationToken ct)
    {
        return await _db.LoginAttempts
            .Where(la => la.UserId == userId)
            .OrderByDescending(la => la.Timestamp)
            .Take(limit)
            .ToListAsync(ct);
    }

    private AnomalyDetectionResult DetectAnomalies(
        LoginAttempt current,
        List<LoginAttempt> recentLogins)
    {
        // No previous logins - first time user, not suspicious
        if (recentLogins.Count == 0)
        {
            return new AnomalyDetectionResult
            {
                IsSuspicious = false,
                Action = SuspiciousLoginAction.Allow
            };
        }

        // Check for new device + new IP (suspicious pattern)
        bool isNewDevice = !string.IsNullOrWhiteSpace(current.DeviceFingerprint) &&
            recentLogins.All(la => la.DeviceFingerprint != current.DeviceFingerprint);

        bool isNewIp = !string.IsNullOrWhiteSpace(current.IpAddress) &&
            recentLogins.All(la => la.IpAddress != current.IpAddress);

        if (isNewDevice && isNewIp)
        {
            return new AnomalyDetectionResult
            {
                IsSuspicious = true,
                Reason = "New device and IP address",
                Action = _defaultAction
            };
        }

        // Check for impossible travel (same IP used from different location recently)
        // Simplified: check if there was a login from a DIFFERENT IP very recently
        // In production, this would use actual geolocation and calculate distance
        LoginAttempt? mostRecent = recentLogins.FirstOrDefault();
        if (mostRecent is not null &&
            !string.IsNullOrWhiteSpace(current.IpAddress) &&
            !string.IsNullOrWhiteSpace(mostRecent.IpAddress) &&
            current.IpAddress != mostRecent.IpAddress)
        {
            TimeSpan timeSinceLastLogin = current.Timestamp - mostRecent.Timestamp;

            if (timeSinceLastLogin.TotalHours < _suspiciousLoginThresholdHours)
            {
                return new AnomalyDetectionResult
                {
                    IsSuspicious = true,
                    Reason = $"Different IP address within {_suspiciousLoginThresholdHours} hours",
                    Action = _defaultAction
                };
            }
        }

        // No anomalies detected
        return new AnomalyDetectionResult
        {
            IsSuspicious = false,
            Action = SuspiciousLoginAction.Allow
        };
    }
}
