using Gatekeeper.Core.Events;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Provides real-time streaming of domain events to subscribers via a pub/sub channel.
/// Used to back the Server-Sent Events (SSE) admin endpoint.
/// </summary>
public interface IEventStreamService
{
    /// <summary>
    /// Subscribes to the real-time domain event stream.
    /// Each call creates an independent channel; the caller receives all events
    /// published after the subscription is created.
    /// The returned async-enumerable completes when <paramref name="ct"/> is cancelled.
    /// </summary>
    /// <param name="ct">Cancellation token signalled when the subscriber disconnects.</param>
    /// <returns>An async-enumerable that yields each <see cref="DomainEvent"/> as it arrives.</returns>
    IAsyncEnumerable<DomainEvent> SubscribeAsync(CancellationToken ct);

    /// <summary>
    /// Publishes a <see cref="DomainEvent"/> to all active subscribers.
    /// Non-blocking: slow or disconnected subscribers are dropped rather than back-pressuring the caller.
    /// </summary>
    /// <param name="domainEvent">The event to publish.</param>
    /// <param name="ct">Cancellation token.</param>
    Task PublishToStreamAsync(DomainEvent domainEvent, CancellationToken ct);
}
