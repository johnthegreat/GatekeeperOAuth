using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Configuration;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.HostedServices;

/// <summary>
/// Background service that periodically syncs HRIS data based on configured intervals.
/// </summary>
public sealed class HrisSyncHostedService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly HrisOptions _options;
    private readonly ILogger<HrisSyncHostedService> _logger;

    public HrisSyncHostedService(
        IServiceScopeFactory scopeFactory,
        IOptions<HrisOptions> options,
        ILogger<HrisSyncHostedService> logger)
    {
        _scopeFactory = scopeFactory;
        _options = options.Value;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled)
        {
            _logger.LogInformation("HRIS sync is disabled");
            return;
        }

        _logger.LogInformation("HRIS sync hosted service started");

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await using var scope = _scopeFactory.CreateAsyncScope();
                var db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();

                // Find configs due for sync
                var configs = await db.Set<HrisIntegrationConfig>()
                    .Where(c => c.IsEnabled && c.SyncIntervalMinutes > 0)
                    .ToListAsync(stoppingToken);

                foreach (var config in configs)
                {
                    if (stoppingToken.IsCancellationRequested) break;

                    var nextSync = (config.LastSyncAt ?? DateTimeOffset.MinValue)
                        .AddMinutes(config.SyncIntervalMinutes);

                    if (DateTimeOffset.UtcNow >= nextSync)
                    {
                        _logger.LogInformation("Triggering HRIS sync for config {ConfigId} ({Provider})",
                            config.Id, config.ProviderType);

                        var service = scope.ServiceProvider
                            .GetRequiredService<Core.Interfaces.IHrisIntegrationService>();
                        await service.TriggerSyncAsync(config.Id, config.TenantId, stoppingToken);
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Error in HRIS sync hosted service");
            }

            // Check every 5 minutes
            await Task.Delay(TimeSpan.FromMinutes(5), stoppingToken);
        }
    }
}
