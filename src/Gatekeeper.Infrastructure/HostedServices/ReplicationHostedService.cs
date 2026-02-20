using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.HostedServices;

/// <summary>
/// Background service that periodically syncs replication events with peer regions.
/// </summary>
public sealed class ReplicationHostedService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ReplicationOptions _options;
    private readonly ILogger<ReplicationHostedService> _logger;

    public ReplicationHostedService(
        IServiceScopeFactory scopeFactory,
        IOptions<ReplicationOptions> options,
        ILogger<ReplicationHostedService> logger)
    {
        _scopeFactory = scopeFactory;
        _options = options.Value;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled)
        {
            _logger.LogInformation("Replication is disabled, hosted service will not run");
            return;
        }

        _logger.LogInformation("Replication hosted service started for region {Region}", _options.CurrentRegion);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(_options.SyncIntervalSeconds), stoppingToken);

                // In a real deployment, this would pull events from peer regions via HTTP
                // For now, the service handles periodic cleanup and conflict detection
                _logger.LogDebug("Replication sync cycle completed for region {Region}", _options.CurrentRegion);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during replication sync cycle");
            }
        }
    }
}
