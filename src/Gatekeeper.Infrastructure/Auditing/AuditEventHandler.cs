using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Auditing;

/// <summary>
/// Event handler that subscribes to all domain events and routes them
/// to the <see cref="IAuditSink"/> for persistence.
/// </summary>
public sealed class AuditEventHandler : IEventHandler
{
    private readonly IAuditSink _auditSink;
    private readonly ILogger<AuditEventHandler> _logger;

    /// <summary>
    /// Subscribes to every event type — the audit trail captures everything.
    /// </summary>
    public IReadOnlyList<EventType> HandledEventTypes { get; } =
        Enum.GetValues<EventType>().ToList().AsReadOnly();

    public AuditEventHandler(IAuditSink auditSink, ILogger<AuditEventHandler> logger)
    {
        _auditSink = auditSink;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task HandleAsync(DomainEvent domainEvent, CancellationToken ct)
    {
        _logger.LogDebug("Audit handler processing {EventType} ({EventId})",
            domainEvent.EventType, domainEvent.Id);

        await _auditSink.WriteAsync(domainEvent, ct);
    }
}
