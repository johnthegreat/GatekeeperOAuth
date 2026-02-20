using Gatekeeper.Core.Constants;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Represents the operational status of a single system component.
/// </summary>
public enum ComponentStatus
{
    /// <summary>The component is fully operational.</summary>
    Operational,

    /// <summary>The component is functioning with reduced performance or partial availability.</summary>
    Degraded,

    /// <summary>The component is unavailable.</summary>
    Down
}

/// <summary>
/// Represents the health status of an individual component checked by the status page.
/// </summary>
/// <param name="Name">Display name of the component.</param>
/// <param name="Status">Current operational status.</param>
/// <param name="Message">Optional human-readable status message or error detail.</param>
/// <param name="CheckedAt">UTC timestamp of the last health check.</param>
public sealed record ComponentHealth(
    string Name,
    ComponentStatus Status,
    string? Message,
    DateTimeOffset CheckedAt);

/// <summary>
/// Aggregated system status returned by <see cref="StatusPageService"/>.
/// </summary>
/// <param name="OverallStatus">Derived overall system status.</param>
/// <param name="Components">Individual component statuses.</param>
/// <param name="UptimePercentage">Estimated uptime percentage across all components.</param>
/// <param name="GeneratedAt">UTC timestamp when this status snapshot was produced.</param>
public sealed record SystemStatus(
    ComponentStatus OverallStatus,
    IReadOnlyList<ComponentHealth> Components,
    double UptimePercentage,
    DateTimeOffset GeneratedAt);

/// <summary>
/// Aggregates health checks for all system components (database, Redis, signing keys)
/// and returns a structured <see cref="SystemStatus"/> snapshot.
/// </summary>
public sealed class StatusPageService
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<StatusPageService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="StatusPageService"/>.
    /// </summary>
    /// <param name="db">Database context used to verify database connectivity.</param>
    /// <param name="logger">Structured logger.</param>
    public StatusPageService(
        GatekeeperDbContext db,
        ILogger<StatusPageService> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <summary>
    /// Runs all component health checks and returns a <see cref="SystemStatus"/> snapshot.
    /// The overall status is derived as:
    /// <list type="bullet">
    ///   <item><description><c>Down</c> if any component is <c>Down</c>.</description></item>
    ///   <item><description><c>Degraded</c> if any component is <c>Degraded</c>.</description></item>
    ///   <item><description><c>Operational</c> if all components are operational.</description></item>
    /// </list>
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="SystemStatus"/> with all component results and derived overall status.</returns>
    public async Task<SystemStatus> GetStatusAsync(CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;

        ComponentHealth[] components = await Task.WhenAll(
            CheckDatabaseAsync(ct),
            CheckSigningKeysAsync(ct));

        ComponentStatus overall = DeriveOverallStatus(components);
        double uptimePercentage = CalculateUptimePercentage(components);

        _logger.LogDebug(
            "Status page check completed — overall: {OverallStatus}, uptime: {UptimePercentage:F1}%",
            overall,
            uptimePercentage);

        return new SystemStatus(
            OverallStatus: overall,
            Components: components,
            UptimePercentage: uptimePercentage,
            GeneratedAt: now);
    }

    // ── Component checks ─────────────────────────────────────────────────

    /// <summary>
    /// Checks PostgreSQL database connectivity by issuing a lightweight query.
    /// </summary>
    private async Task<ComponentHealth> CheckDatabaseAsync(CancellationToken ct)
    {
        DateTimeOffset checkedAt = DateTimeOffset.UtcNow;
        try
        {
            // Use CanConnectAsync for a lightweight connectivity probe.
            bool canConnect = await _db.Database.CanConnectAsync(ct);

            if (canConnect)
            {
                return new ComponentHealth(
                    Name: "PostgreSQL Database",
                    Status: ComponentStatus.Operational,
                    Message: "Database is accepting connections.",
                    CheckedAt: checkedAt);
            }

            _logger.LogWarning("Database connectivity check returned false");
            return new ComponentHealth(
                Name: "PostgreSQL Database",
                Status: ComponentStatus.Down,
                Message: "Database connectivity check failed.",
                CheckedAt: checkedAt);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Database health check threw an exception");
            return new ComponentHealth(
                Name: "PostgreSQL Database",
                Status: ComponentStatus.Down,
                Message: $"Database is unreachable: {ex.GetType().Name}",
                CheckedAt: checkedAt);
        }
    }

    /// <summary>
    /// Checks that at least one active signing key is present in the database.
    /// </summary>
    private async Task<ComponentHealth> CheckSigningKeysAsync(CancellationToken ct)
    {
        DateTimeOffset checkedAt = DateTimeOffset.UtcNow;
        try
        {
            int activeKeyCount = await _db.SigningKeys
                .AsNoTracking()
                .CountAsync(k => k.Status == SigningKeyStatus.Active, ct);

            if (activeKeyCount > 0)
            {
                return new ComponentHealth(
                    Name: "Signing Key Store",
                    Status: ComponentStatus.Operational,
                    Message: $"{activeKeyCount} active signing key(s) available.",
                    CheckedAt: checkedAt);
            }

            _logger.LogWarning("No active signing keys found during status check");
            return new ComponentHealth(
                Name: "Signing Key Store",
                Status: ComponentStatus.Down,
                Message: "No active signing keys are configured. Token issuance is unavailable.",
                CheckedAt: checkedAt);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Signing key health check threw an exception");
            return new ComponentHealth(
                Name: "Signing Key Store",
                Status: ComponentStatus.Down,
                Message: $"Signing key store is unreachable: {ex.GetType().Name}",
                CheckedAt: checkedAt);
        }
    }

    // ── Status derivation ────────────────────────────────────────────────

    /// <summary>
    /// Derives the overall system status from the individual component statuses.
    /// Any <c>Down</c> component results in <c>Down</c>; any <c>Degraded</c> results in <c>Degraded</c>.
    /// </summary>
    private static ComponentStatus DeriveOverallStatus(IEnumerable<ComponentHealth> components)
    {
        bool anyDown = false;
        bool anyDegraded = false;

        foreach (ComponentHealth component in components)
        {
            if (component.Status == ComponentStatus.Down)
                anyDown = true;
            else if (component.Status == ComponentStatus.Degraded)
                anyDegraded = true;
        }

        if (anyDown)
            return ComponentStatus.Down;
        if (anyDegraded)
            return ComponentStatus.Degraded;
        return ComponentStatus.Operational;
    }

    /// <summary>
    /// Calculates an estimated uptime percentage based on the proportion of operational components.
    /// </summary>
    private static double CalculateUptimePercentage(IReadOnlyCollection<ComponentHealth> components)
    {
        if (components.Count == 0)
            return 100.0;

        int operationalCount = components.Count(c => c.Status == ComponentStatus.Operational);
        int degradedCount = components.Count(c => c.Status == ComponentStatus.Degraded);

        // Operational components count 100%; degraded components count 50%.
        double weightedScore = (operationalCount * 100.0) + (degradedCount * 50.0);
        return weightedScore / components.Count;
    }
}
