using System.Runtime.CompilerServices;
using System.Threading.Channels;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Events;

/// <summary>
/// Thread-safe, in-process broadcast implementation of <see cref="IEventStreamService"/>.
/// Each subscriber receives its own bounded <see cref="Channel{T}"/>; events are fanned-out
/// to all registered channels on each <see cref="PublishToStreamAsync"/> call.
/// </summary>
/// <remarks>
/// Registered as a singleton. Slow or disconnected consumers will experience
/// dropped events (DropOldest) rather than back-pressuring publishers.
/// </remarks>
public sealed class EventStreamService : IEventStreamService
{
    /// <summary>Maximum number of queued events per subscriber before oldest are dropped.</summary>
    private const int ChannelCapacity = 512;

    private readonly object _lock = new();
    private readonly List<Channel<DomainEvent>> _subscribers = [];
    private readonly ILogger<EventStreamService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="EventStreamService"/>.
    /// </summary>
    public EventStreamService(ILogger<EventStreamService> logger)
    {
        _logger = logger;
    }

    /// <inheritdoc />
    public async IAsyncEnumerable<DomainEvent> SubscribeAsync(
        [EnumeratorCancellation] CancellationToken ct)
    {
        Channel<DomainEvent> channel = Channel.CreateBounded<DomainEvent>(new BoundedChannelOptions(ChannelCapacity)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleWriter = false,
            SingleReader = true
        });

        lock (_lock)
        {
            _subscribers.Add(channel);
        }

        _logger.LogDebug("SSE subscriber connected. Total subscribers: {Count}", SubscriberCount);

        try
        {
            await foreach (DomainEvent evt in channel.Reader.ReadAllAsync(ct))
            {
                yield return evt;
            }
        }
        finally
        {
            lock (_lock)
            {
                _subscribers.Remove(channel);
            }

            try
            {
                channel.Writer.TryComplete();
            }
            catch (ChannelClosedException)
            {
                // Already completed — normal during shutdown.
            }

            _logger.LogDebug("SSE subscriber disconnected. Total subscribers: {Count}", SubscriberCount);
        }
    }

    /// <inheritdoc />
    public Task PublishToStreamAsync(DomainEvent domainEvent, CancellationToken ct)
    {
        Channel<DomainEvent>[] snapshot;

        lock (_lock)
        {
            snapshot = [.. _subscribers];
        }

        foreach (Channel<DomainEvent> channel in snapshot)
        {
            if (!channel.Writer.TryWrite(domainEvent))
            {
                _logger.LogWarning(
                    "SSE channel full for subscriber — dropping event {EventType} ({EventId})",
                    domainEvent.EventType, domainEvent.Id);
            }
        }

        return Task.CompletedTask;
    }

    /// <summary>Returns the current number of active subscribers (for diagnostics).</summary>
    public int SubscriberCount
    {
        get
        {
            lock (_lock)
            {
                return _subscribers.Count;
            }
        }
    }
}
