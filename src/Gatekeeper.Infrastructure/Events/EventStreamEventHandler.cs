using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Events;

/// <summary>
/// Domain event handler that fans all events into the <see cref="IEventStreamService"/>
/// for real-time SSE delivery. Subscribes to every <see cref="EventType"/>.
/// </summary>
public sealed class EventStreamEventHandler : IEventHandler
{
    private readonly IEventStreamService _eventStreamService;
    private readonly ILogger<EventStreamEventHandler> _logger;

    /// <summary>
    /// Subscribes to every event type so that all domain events are forwarded
    /// to the real-time SSE stream.
    /// </summary>
    public IReadOnlyList<EventType> HandledEventTypes { get; } =
        Enum.GetValues<EventType>().ToList().AsReadOnly();

    /// <summary>
    /// Initializes a new instance of <see cref="EventStreamEventHandler"/>.
    /// </summary>
    public EventStreamEventHandler(
        IEventStreamService eventStreamService,
        ILogger<EventStreamEventHandler> logger)
    {
        _eventStreamService = eventStreamService;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task HandleAsync(DomainEvent domainEvent, CancellationToken ct)
    {
        _logger.LogDebug("Forwarding event {EventType} ({EventId}) to SSE stream",
            domainEvent.EventType, domainEvent.Id);

        await _eventStreamService.PublishToStreamAsync(domainEvent, ct);
    }
}
