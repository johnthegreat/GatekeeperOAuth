using System.Diagnostics.Metrics;

namespace Gatekeeper.Infrastructure.Metrics;

/// <summary>
/// Application-level metrics for Gatekeeper.
/// Uses System.Diagnostics.Metrics for OpenTelemetry compatibility.
/// </summary>
public sealed class GatekeeperMetrics
{
    public static readonly string MeterName = "Gatekeeper";

    private readonly Counter<long> _tokensIssuedTotal;
    private readonly Counter<long> _loginAttemptsTotal;
    private readonly Counter<long> _mfaChallengesTotal;
    private readonly Counter<long> _refreshTokenRotationsTotal;
    private readonly Counter<long> _refreshTokenReuseDetectedTotal;

    public GatekeeperMetrics(IMeterFactory meterFactory)
    {
        Meter meter = meterFactory.Create(MeterName);

        _tokensIssuedTotal = meter.CreateCounter<long>(
            "gatekeeper.tokens_issued_total",
            description: "Total number of tokens issued");

        _loginAttemptsTotal = meter.CreateCounter<long>(
            "gatekeeper.login_attempts_total",
            description: "Total number of login attempts");

        _mfaChallengesTotal = meter.CreateCounter<long>(
            "gatekeeper.mfa_challenges_total",
            description: "Total number of MFA challenges");

        _refreshTokenRotationsTotal = meter.CreateCounter<long>(
            "gatekeeper.refresh_token_rotations_total",
            description: "Total number of refresh token rotations");

        _refreshTokenReuseDetectedTotal = meter.CreateCounter<long>(
            "gatekeeper.refresh_token_reuse_detected_total",
            description: "Total number of refresh token reuse detections");
    }

    public void RecordTokenIssued(string grantType)
    {
        _tokensIssuedTotal.Add(1, new KeyValuePair<string, object?>("grant_type", grantType));
    }

    public void RecordLoginAttempt(string result)
    {
        _loginAttemptsTotal.Add(1, new KeyValuePair<string, object?>("result", result));
    }

    public void RecordMfaChallenge()
    {
        _mfaChallengesTotal.Add(1);
    }

    public void RecordRefreshTokenRotation()
    {
        _refreshTokenRotationsTotal.Add(1);
    }

    public void RecordRefreshTokenReuseDetected()
    {
        _refreshTokenReuseDetectedTotal.Add(1);
    }
}
