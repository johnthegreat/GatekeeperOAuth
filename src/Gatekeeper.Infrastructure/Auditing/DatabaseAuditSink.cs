using System.Text.Json;
using System.Threading.Channels;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Auditing;

/// <summary>
/// Writes audit events to the AuditEvent table via a background worker.
/// Uses <see cref="Channel{T}"/> to decouple request processing from DB writes.
/// </summary>
public sealed class DatabaseAuditSink : IAuditSink, IHostedService, IDisposable
{
    private readonly Channel<DomainEvent> _channel;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<DatabaseAuditSink> _logger;
    private Task? _workerTask;
    private CancellationTokenSource? _cts;

    public DatabaseAuditSink(IServiceScopeFactory scopeFactory, ILogger<DatabaseAuditSink> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
        _channel = Channel.CreateBounded<DomainEvent>(new BoundedChannelOptions(1000)
        {
            FullMode = BoundedChannelFullMode.DropOldest
        });
    }

    /// <inheritdoc />
    public async Task WriteAsync(DomainEvent auditEvent, CancellationToken ct)
    {
        if (!_channel.Writer.TryWrite(auditEvent))
        {
            _logger.LogWarning("Audit event channel full — dropping event {EventType}", auditEvent.EventType);
        }

        await Task.CompletedTask;
    }

    /// <summary>Starts the background writer.</summary>
    public Task StartAsync(CancellationToken cancellationToken)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _workerTask = ProcessEventsAsync(_cts.Token);
        return Task.CompletedTask;
    }

    /// <summary>Gracefully stops the background writer, draining remaining events.</summary>
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        try
        {
            _channel.Writer.Complete();
        }
        catch (ChannelClosedException)
        {
            // Channel already completed — this is fine during shutdown
        }

        if (_workerTask is not null)
            await _workerTask;

        try
        {
            _cts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // CTS already disposed — this is fine during shutdown
        }
    }

    public void Dispose()
    {
        _cts?.Dispose();
    }

    private async Task ProcessEventsAsync(CancellationToken ct)
    {
        await foreach (DomainEvent domainEvent in _channel.Reader.ReadAllAsync(ct))
        {
            try
            {
                using IServiceScope scope = _scopeFactory.CreateScope();
                GatekeeperDbContext db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();

                var auditEvent = new AuditEvent
                {
                    Id = domainEvent.Id,
                    TenantId = domainEvent.TenantId,
                    EventType = domainEvent.EventType,
                    ActorType = domainEvent.ActorType,
                    ActorId = domainEvent.ActorId,
                    TargetType = domainEvent.TargetType,
                    TargetId = domainEvent.TargetId,
                    CorrelationId = domainEvent.CorrelationId,
                    Details = domainEvent.Data is not null
                        ? JsonSerializer.Serialize(domainEvent.Data)
                        : null,
                    CreatedAt = domainEvent.Timestamp
                };

                // Enrich with request metadata if present in Data dictionary.
                if (domainEvent.Data is not null)
                {
                    if (domainEvent.Data.TryGetValue("IpAddress", out object? ip))
                        auditEvent.IpAddress = ip?.ToString();
                    if (domainEvent.Data.TryGetValue("UserAgent", out object? ua))
                        auditEvent.UserAgent = ua?.ToString();
                }

                db.AuditEvents.Add(auditEvent);
                await db.SaveChangesAsync(ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Failed to persist audit event {EventType}", domainEvent.EventType);
            }
        }
    }
}
