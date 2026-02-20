using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Events;

/// <summary>
/// In-process event publisher that fans out domain events to all registered
/// <see cref="IEventHandler"/> instances whose <see cref="IEventHandler.HandledEventTypes"/>
/// includes the event's type.
/// </summary>
public sealed class EventPublisher : IEventPublisher
{
    private readonly IEnumerable<IEventHandler> _handlers;
    private readonly ILogger<EventPublisher> _logger;

    public EventPublisher(
        IEnumerable<IEventHandler> handlers,
        ILogger<EventPublisher> logger)
    {
        _handlers = handlers;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task PublishAsync(DomainEvent domainEvent, CancellationToken ct)
    {
        _logger.LogDebug("Publishing event {EventType} ({EventId})",
            domainEvent.EventType, domainEvent.Id);

        foreach (IEventHandler handler in _handlers)
        {
            if (!handler.HandledEventTypes.Contains(domainEvent.EventType))
                continue;

            try
            {
                await handler.HandleAsync(domainEvent, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Log and continue — one handler failure should not block others
                _logger.LogError(ex,
                    "Event handler {Handler} failed processing {EventType} ({EventId})",
                    handler.GetType().Name, domainEvent.EventType, domainEvent.Id);
            }
        }
    }
}
