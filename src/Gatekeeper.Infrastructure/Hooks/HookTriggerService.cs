using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Hooks;

/// <summary>
/// Service that triggers webhook executions when domain events occur.
/// Queries active <see cref="HookDefinition"/> records matching the event type
/// and dispatches each via <see cref="IHookExecutor"/>.
/// Also implements <see cref="IEventHandler"/> to automatically subscribe to
/// all domain events and trigger matching hooks.
/// </summary>
public sealed class HookTriggerService : IHookTriggerService, IEventHandler
{
    private readonly GatekeeperDbContext _db;
    private readonly IHookExecutor _hookExecutor;
    private readonly IServiceProvider _serviceProvider;
    private readonly ILogger<HookTriggerService> _logger;

    /// <summary>
    /// Subscribes to all event types so that any domain event can trigger matching hooks.
    /// </summary>
    public IReadOnlyList<EventType> HandledEventTypes { get; } =
        Enum.GetValues<EventType>().ToList().AsReadOnly();

    /// <summary>
    /// Initializes a new instance of <see cref="HookTriggerService"/>.
    /// </summary>
    /// <param name="db">Database context for querying hook definitions.</param>
    /// <param name="hookExecutor">Executor for sending HTTP hook deliveries.</param>
    /// <param name="serviceProvider">Service provider for lazy resolution of IEventPublisher
    /// (avoids circular DI: EventPublisher → IEventHandler → HookTriggerService → IEventPublisher).</param>
    /// <param name="logger">Logger instance.</param>
    public HookTriggerService(
        GatekeeperDbContext db,
        IHookExecutor hookExecutor,
        IServiceProvider serviceProvider,
        ILogger<HookTriggerService> logger)
    {
        _db = db;
        _hookExecutor = hookExecutor;
        _serviceProvider = serviceProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task TriggerHooksAsync(
        EventType eventType,
        Dictionary<string, object?> data,
        CancellationToken ct)
    {
        // Avoid infinite loops: don't trigger hooks for hook execution events
        if (eventType is EventType.HookExecutionSucceeded or EventType.HookExecutionFailed)
            return;

        List<HookDefinition> activeHooks = await _db.HookDefinitions
            .Where(h => h.IsActive && h.EventType == eventType)
            .ToListAsync(ct);

        if (activeHooks.Count == 0)
            return;

        _logger.LogDebug(
            "Found {HookCount} active hooks for event type {EventType}",
            activeHooks.Count, eventType);

        string correlationId = Guid.NewGuid().ToString();

        var payload = new HookPayload(
            EventType: eventType.ToString(),
            Timestamp: DateTime.UtcNow,
            CorrelationId: correlationId,
            Data: data);

        foreach (HookDefinition hook in activeHooks)
        {
            try
            {
                HookExecutionResult result = await _hookExecutor.ExecuteAsync(hook, payload, ct);

                // Publish outcome event (but these won't trigger further hooks due to guard above)
                EventType outcomeEventType = result.Success
                    ? EventType.HookExecutionSucceeded
                    : EventType.HookExecutionFailed;

                // Resolve lazily to avoid circular DI at construction time.
                IEventPublisher eventPublisher = _serviceProvider.GetRequiredService<IEventPublisher>();
                await eventPublisher.PublishAsync(new DomainEvent(
                    Id: Guid.NewGuid(),
                    EventType: outcomeEventType,
                    TenantId: hook.TenantId,
                    ActorType: ActorType.System,
                    ActorId: null,
                    TargetType: "HookDefinition",
                    TargetId: hook.Id.ToString(),
                    Timestamp: DateTimeOffset.UtcNow,
                    CorrelationId: correlationId,
                    Data: new Dictionary<string, object>
                    {
                        ["hookId"] = hook.Id.ToString(),
                        ["hookName"] = hook.Name,
                        ["eventType"] = eventType.ToString(),
                        ["httpStatusCode"] = result.HttpStatusCode,
                        ["success"] = result.Success,
                        ["durationMs"] = result.Duration.TotalMilliseconds
                    }
                ), ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex,
                    "Failed to execute hook {HookId} ({HookName}) for event {EventType}",
                    hook.Id, hook.Name, eventType);
            }
        }
    }

    /// <inheritdoc />
    public async Task HandleAsync(DomainEvent domainEvent, CancellationToken ct)
    {
        Dictionary<string, object?> data = domainEvent.Data?.ToDictionary(
            kvp => kvp.Key,
            kvp => (object?)kvp.Value) ?? [];

        // Enrich data with standard event fields
        data.TryAdd("actorType", domainEvent.ActorType.ToString());
        data.TryAdd("actorId", domainEvent.ActorId);
        data.TryAdd("targetType", domainEvent.TargetType);
        data.TryAdd("targetId", domainEvent.TargetId);

        await TriggerHooksAsync(domainEvent.EventType, data, ct);
    }
}
