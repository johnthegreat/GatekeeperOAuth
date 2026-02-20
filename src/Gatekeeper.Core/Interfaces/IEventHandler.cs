using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Reacts to domain events. Multiple handlers can subscribe to the same event type.
/// </summary>
public interface IEventHandler
{
    /// <summary>
    /// The event types this handler is interested in.
    /// </summary>
    IReadOnlyList<EventType> HandledEventTypes { get; }

    /// <summary>
    /// Processes a domain event.
    /// </summary>
    Task HandleAsync(DomainEvent domainEvent, CancellationToken ct);
}
