using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Detects anomalies in login patterns to prevent account takeover.
/// </summary>
public interface IAnomalyDetectionService
{
    /// <summary>
    /// Records a login attempt and performs anomaly detection.
    /// </summary>
    /// <param name="userId">User ID.</param>
    /// <param name="ipAddress">IP address.</param>
    /// <param name="userAgent">User agent string.</param>
    /// <param name="deviceFingerprint">Device fingerprint.</param>
    /// <param name="success">Whether login was successful.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Anomaly detection result.</returns>
    Task<AnomalyDetectionResult> RecordAndDetectAsync(
        Guid userId,
        string? ipAddress,
        string? userAgent,
        string? deviceFingerprint,
        bool success,
        CancellationToken ct);

    /// <summary>
    /// Gets recent login attempts for a user.
    /// </summary>
    /// <param name="userId">User ID.</param>
    /// <param name="limit">Maximum number of attempts to return.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>List of login attempts.</returns>
    Task<IReadOnlyList<LoginAttempt>> GetRecentAttemptsAsync(
        Guid userId,
        int limit,
        CancellationToken ct);
}

/// <summary>
/// Result of anomaly detection for a login attempt.
/// </summary>
public sealed record AnomalyDetectionResult
{
    /// <summary>Whether the login is suspicious.</summary>
    public bool IsSuspicious { get; init; }

    /// <summary>Reason for suspicion.</summary>
    public string? Reason { get; init; }

    /// <summary>Recommended action.</summary>
    public SuspiciousLoginAction Action { get; init; }
}

/// <summary>
/// Actions to take for suspicious logins.
/// </summary>
public enum SuspiciousLoginAction
{
    /// <summary>Allow the login (no action).</summary>
    Allow,

    /// <summary>Notify user via email but allow login.</summary>
    Notify,

    /// <summary>Challenge with MFA even if already completed.</summary>
    ChallengeMfa,

    /// <summary>Block the login attempt.</summary>
    Block
}
