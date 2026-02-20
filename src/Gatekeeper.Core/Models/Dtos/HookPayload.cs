namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Payload delivered to a hook endpoint via HTTP POST.
/// Contains the event type, timestamp, correlation ID, and event-specific data.
/// </summary>
public sealed record HookPayload(
    string EventType,
    DateTime Timestamp,
    string CorrelationId,
    Dictionary<string, object?> Data
);
