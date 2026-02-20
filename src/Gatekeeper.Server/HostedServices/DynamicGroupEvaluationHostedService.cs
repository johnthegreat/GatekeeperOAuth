using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.HostedServices;

/// <summary>
/// Background service that periodically re-evaluates all dynamic group memberships.
/// Uses <see cref="IDynamicGroupEvaluationService"/> to find all dynamic groups and
/// sync their membership according to each group's configured membership rule.
/// </summary>
/// <remarks>
/// The evaluation interval is configurable via <see cref="DynamicGroupOptions.EvaluationIntervalMinutes"/>
/// (environment variable <c>GATEKEEPER__DynamicGroups__EvaluationIntervalMinutes</c>).
/// The default interval is 15 minutes.
/// </remarks>
public sealed class DynamicGroupEvaluationHostedService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TimeSpan _evaluationInterval;
    private readonly ILogger<DynamicGroupEvaluationHostedService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="DynamicGroupEvaluationHostedService"/>.
    /// </summary>
    public DynamicGroupEvaluationHostedService(
        IServiceScopeFactory scopeFactory,
        IOptions<DynamicGroupOptions> options,
        ILogger<DynamicGroupEvaluationHostedService> logger)
    {
        _scopeFactory = scopeFactory;
        _evaluationInterval = TimeSpan.FromMinutes(options.Value.EvaluationIntervalMinutes);
        _logger = logger;
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "Dynamic group evaluation hosted service started — interval: {Interval}",
            _evaluationInterval);

        // Stagger the first run to avoid competing with other startup work.
        await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            await RunEvaluationCycleAsync(stoppingToken);

            try
            {
                await Task.Delay(_evaluationInterval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        _logger.LogInformation("Dynamic group evaluation hosted service stopped");
    }

    /// <summary>
    /// Runs a single evaluation cycle inside a new DI scope so that scoped services
    /// (EF Core DbContext, IDynamicGroupEvaluationService) are properly disposed.
    /// </summary>
    private async Task RunEvaluationCycleAsync(CancellationToken ct)
    {
        _logger.LogDebug("Starting dynamic group evaluation cycle");

        try
        {
            await using AsyncServiceScope scope = _scopeFactory.CreateAsyncScope();
            IDynamicGroupEvaluationService evaluationService =
                scope.ServiceProvider.GetRequiredService<IDynamicGroupEvaluationService>();

            await evaluationService.EvaluateAllDynamicGroupsAsync(ct);

            _logger.LogDebug("Dynamic group evaluation cycle completed successfully");
        }
        catch (OperationCanceledException)
        {
            _logger.LogDebug("Dynamic group evaluation cycle was cancelled");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unhandled exception in dynamic group evaluation cycle");
        }
    }
}
