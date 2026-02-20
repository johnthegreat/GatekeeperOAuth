using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Auditing;

/// <summary>
/// Domain event handler that forwards all events to the <see cref="SyslogAuditSink"/>
/// for RFC 5424 syslog forwarding. Registered alongside <see cref="AuditEventHandler"/>
/// so both the database sink and the syslog sink receive every event.
/// </summary>
public sealed class SyslogEventHandler : IEventHandler
{
    private readonly SyslogAuditSink _syslogSink;
    private readonly ILogger<SyslogEventHandler> _logger;

    /// <summary>
    /// Subscribes to every event type so all audit events are forwarded to syslog.
    /// </summary>
    public IReadOnlyList<EventType> HandledEventTypes { get; } =
        Enum.GetValues<EventType>().ToList().AsReadOnly();

    /// <summary>
    /// Initializes a new instance of <see cref="SyslogEventHandler"/>.
    /// </summary>
    public SyslogEventHandler(
        SyslogAuditSink syslogSink,
        ILogger<SyslogEventHandler> logger)
    {
        _syslogSink = syslogSink;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task HandleAsync(DomainEvent domainEvent, CancellationToken ct)
    {
        _logger.LogDebug("Forwarding event {EventType} ({EventId}) to syslog sink",
            domainEvent.EventType, domainEvent.Id);

        await _syslogSink.WriteAsync(domainEvent, ct);
    }
}
