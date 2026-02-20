using Gatekeeper.Core.Events;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Publishes domain events to all registered subscribers.
/// </summary>
public interface IEventPublisher
{
    /// <summary>
    /// Publishes a domain event. All registered <see cref="IEventHandler"/>
    /// instances for this event type will be notified.
    /// </summary>
    Task PublishAsync(DomainEvent domainEvent, CancellationToken ct);
}
