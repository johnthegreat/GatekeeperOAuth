using System.Collections.Concurrent;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.HostedServices;

/// <summary>
/// Background service that periodically runs system health checks every 30 seconds,
/// stores the latest <see cref="SystemStatus"/> in memory, and publishes a
/// <see cref="EventType.SystemStatusChanged"/> domain event when the overall status transitions.
/// </summary>
/// <remarks>
/// The service uses <see cref="IServiceScopeFactory"/> to create a new DI scope per cycle
/// so that scoped services (EF Core DbContext, <see cref="StatusPageService"/>) are
/// properly created and disposed on each check.
/// </remarks>
public sealed class StatusPageHostedService : BackgroundService
{
    private static readonly TimeSpan CheckInterval = TimeSpan.FromSeconds(30);

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<StatusPageHostedService> _logger;

    /// <summary>
    /// Thread-safe storage for the most recent status snapshot, keyed by a single
    /// sentinel key <c>"current"</c>. External callers can read <see cref="LatestStatus"/>
    /// without taking a lock.
    /// </summary>
    private readonly ConcurrentDictionary<string, SystemStatus> _latestStatusStore = new();

    /// <summary>
    /// The overall <see cref="ComponentStatus"/> from the previous check cycle, used to
    /// detect transitions that should trigger a <see cref="EventType.SystemStatusChanged"/> event.
    /// </summary>
    private ComponentStatus? _previousOverallStatus;

    /// <summary>
    /// Initializes a new instance of <see cref="StatusPageHostedService"/>.
    /// </summary>
    /// <param name="scopeFactory">Factory for creating DI scopes per health check cycle.</param>
    /// <param name="logger">Structured logger.</param>
    public StatusPageHostedService(
        IServiceScopeFactory scopeFactory,
        ILogger<StatusPageHostedService> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    /// <summary>
    /// Returns the most recent system status snapshot, or <c>null</c> if no check has
    /// completed yet.
    /// </summary>
    public SystemStatus? LatestStatus =>
        _latestStatusStore.TryGetValue("current", out SystemStatus? status) ? status : null;

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "StatusPageHostedService started — polling every {IntervalSeconds}s",
            CheckInterval.TotalSeconds);

        // Brief startup delay to avoid competing with application startup.
        await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            await RunHealthCheckCycleAsync(stoppingToken);

            try
            {
                await Task.Delay(CheckInterval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        _logger.LogInformation("StatusPageHostedService stopped");
    }

    /// <summary>
    /// Executes a single health check cycle inside a new DI scope.
    /// Stores the result and publishes a change event if the overall status has changed.
    /// </summary>
    private async Task RunHealthCheckCycleAsync(CancellationToken ct)
    {
        try
        {
            await using AsyncServiceScope scope = _scopeFactory.CreateAsyncScope();

            StatusPageService statusPageService =
                scope.ServiceProvider.GetRequiredService<StatusPageService>();

            IEventPublisher eventPublisher =
                scope.ServiceProvider.GetRequiredService<IEventPublisher>();

            SystemStatus newStatus = await statusPageService.GetStatusAsync(ct);

            _latestStatusStore["current"] = newStatus;

            _logger.LogDebug(
                "Health check completed — overall status: {OverallStatus}, uptime: {UptimePercentage:F1}%",
                newStatus.OverallStatus,
                newStatus.UptimePercentage);

            // Detect status transitions and publish a domain event.
            if (_previousOverallStatus.HasValue &&
                _previousOverallStatus.Value != newStatus.OverallStatus)
            {
                _logger.LogInformation(
                    "System status changed: {OldStatus} -> {NewStatus}",
                    _previousOverallStatus.Value,
                    newStatus.OverallStatus);

                await eventPublisher.PublishAsync(new DomainEvent(
                    Guid.NewGuid(),
                    EventType.SystemStatusChanged,
                    null,
                    ActorType.System,
                    null,
                    "SystemStatus",
                    null,
                    DateTimeOffset.UtcNow,
                    null,
                    new Dictionary<string, object>
                    {
                        ["previous_status"] = _previousOverallStatus.Value.ToString(),
                        ["new_status"] = newStatus.OverallStatus.ToString(),
                        ["uptime_percentage"] = newStatus.UptimePercentage
                    }),
                    ct);
            }

            _previousOverallStatus = newStatus.OverallStatus;
        }
        catch (OperationCanceledException)
        {
            _logger.LogDebug("Health check cycle was cancelled");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unhandled exception during status page health check cycle");
        }
    }
}
