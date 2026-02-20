using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Events;

/// <summary>
/// Strongly-typed domain event published via <see cref="Interfaces.IEventPublisher"/>.
/// </summary>
public sealed record DomainEvent(
    Guid Id,
    EventType EventType,
    Guid? TenantId,
    ActorType ActorType,
    string? ActorId,
    string? TargetType,
    string? TargetId,
    DateTimeOffset Timestamp,
    string? CorrelationId,
    IDictionary<string, object>? Data
);
