using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Triggers webhook executions when domain events occur.
/// Finds all active <see cref="Models.HookDefinition"/> instances matching
/// the event type and dispatches them via <see cref="IHookExecutor"/>.
/// </summary>
public interface IHookTriggerService
{
    /// <summary>
    /// Finds all active hooks subscribed to the given event type and
    /// executes them with the provided data dictionary.
    /// </summary>
    /// <param name="eventType">The type of event that occurred.</param>
    /// <param name="data">Key-value pairs describing the event context.</param>
    /// <param name="ct">Cancellation token.</param>
    Task TriggerHooksAsync(EventType eventType, Dictionary<string, object?> data, CancellationToken ct);
}
