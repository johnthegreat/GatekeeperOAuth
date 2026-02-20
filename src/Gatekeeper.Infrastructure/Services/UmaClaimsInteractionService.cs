using System.Collections.Concurrent;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Handles UMA 2.0 claims gathering interaction.
/// Stores claims state in memory (production would use a distributed cache).
/// </summary>
public sealed class UmaClaimsInteractionService : IUmaClaimsInteractionService
{
    private readonly ConcurrentDictionary<string, ClaimsGatheringState> _state = new();
    private readonly IEventPublisher _events;
    private readonly ILogger<UmaClaimsInteractionService> _logger;

    public UmaClaimsInteractionService(IEventPublisher events, ILogger<UmaClaimsInteractionService> logger)
    {
        _events = events;
        _logger = logger;
    }

    public async Task<string> InitiateClaimsGatheringAsync(Guid tenantId, string ticket,
        IReadOnlyList<string> requiredClaims, string redirectUri, CancellationToken ct)
    {
        _state[ticket] = new ClaimsGatheringState(requiredClaims.ToList(), redirectUri, new Dictionary<string, string>());

        string claimsRedirectUri = $"{redirectUri}?ticket={Uri.EscapeDataString(ticket)}" +
                                   $"&claims={Uri.EscapeDataString(string.Join(",", requiredClaims))}";

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.UmaClaimsGatheringInitiated, tenantId,
            ActorType.System, null, "UmaPermissionTicket", ticket,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["requiredClaims"] = string.Join(",", requiredClaims)
            }), ct);

        _logger.LogInformation("UMA claims gathering initiated for ticket {Ticket}", ticket);
        return claimsRedirectUri;
    }

    public Task<string> CompleteClaimsGatheringAsync(Guid tenantId, string ticket,
        IDictionary<string, string> collectedClaims, CancellationToken ct)
    {
        if (!_state.TryGetValue(ticket, out ClaimsGatheringState? state))
            throw new InvalidOperationException($"No claims gathering session for ticket {ticket}.");

        foreach ((string key, string value) in collectedClaims)
            state.CollectedClaims[key] = value;

        _logger.LogInformation("UMA claims gathering completed for ticket {Ticket}", ticket);
        return Task.FromResult(ticket);
    }

    public Task<IReadOnlyList<string>> GetRequiredClaimsAsync(Guid tenantId, string ticket, CancellationToken ct)
    {
        if (!_state.TryGetValue(ticket, out ClaimsGatheringState? state))
            return Task.FromResult<IReadOnlyList<string>>([]);

        IReadOnlyList<string> remaining = state.RequiredClaims
            .Where(c => !state.CollectedClaims.ContainsKey(c))
            .ToList();

        return Task.FromResult(remaining);
    }

    private sealed record ClaimsGatheringState(
        List<string> RequiredClaims,
        string RedirectUri,
        Dictionary<string, string> CollectedClaims);
}
