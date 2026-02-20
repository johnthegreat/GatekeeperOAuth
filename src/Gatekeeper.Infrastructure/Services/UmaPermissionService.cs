using System.Security.Cryptography;
using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages UMA 2.0 permission tickets, policy evaluation, and RPT issuance logic.
/// </summary>
public sealed class UmaPermissionService : IUmaPermissionService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _events;
    private readonly ILogger<UmaPermissionService> _logger;

    public UmaPermissionService(GatekeeperDbContext db, IEventPublisher events, ILogger<UmaPermissionService> logger)
    {
        _db = db;
        _events = events;
        _logger = logger;
    }

    public async Task<UmaPermissionTicket> CreateTicketAsync(Guid tenantId, Guid resourceId, Guid clientId,
        string scopes, CancellationToken ct)
    {
        string ticket = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        var permTicket = new UmaPermissionTicket
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Ticket = ticket,
            ResourceId = resourceId,
            Scopes = scopes,
            ClientId = clientId,
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10),
            IsConsumed = false
        };

        _db.UmaPermissionTickets.Add(permTicket);
        await _db.SaveChangesAsync(ct);

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.UmaPermissionTicketCreated, tenantId,
            ActorType.System, clientId.ToString(), "UmaPermissionTicket", permTicket.Id.ToString(),
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["resourceId"] = resourceId.ToString(),
                ["scopes"] = scopes
            }), ct);

        _logger.LogInformation("UMA permission ticket {TicketId} created for resource {ResourceId}", permTicket.Id, resourceId);
        return permTicket;
    }

    public async Task<UmaPermissionTicket?> ResolveTicketAsync(Guid tenantId, string ticket, CancellationToken ct)
    {
        return await _db.UmaPermissionTickets
            .Where(t => t.TenantId == tenantId && t.Ticket == ticket && !t.IsConsumed && t.ExpiresAt > DateTimeOffset.UtcNow)
            .FirstOrDefaultAsync(ct);
    }

    public async Task ConsumeTicketAsync(Guid ticketId, CancellationToken ct)
    {
        UmaPermissionTicket? ticket = await _db.UmaPermissionTickets
            .Where(t => t.Id == ticketId)
            .FirstOrDefaultAsync(ct);

        if (ticket is not null)
        {
            ticket.IsConsumed = true;
            await _db.SaveChangesAsync(ct);
        }
    }

    public async Task<UmaPolicyEvaluationResult> EvaluatePoliciesAsync(Guid tenantId, UmaPermissionTicket ticket,
        string? claimantSub, IDictionary<string, string>? claimantClaims, CancellationToken ct)
    {
        List<UmaPolicy> policies = await _db.UmaPolicies
            .Where(p => p.TenantId == tenantId && p.ResourceId == ticket.ResourceId)
            .ToListAsync(ct);

        if (policies.Count == 0)
        {
            _logger.LogInformation("No UMA policies found for resource {ResourceId} — denying", ticket.ResourceId);
            return new UmaPolicyEvaluationResult(false, [], false, null);
        }

        string[] requestedScopes = ticket.Scopes.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var grantedScopes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (UmaPolicy policy in policies)
        {
            if (!MatchesClaimant(policy, claimantSub, claimantClaims))
                continue;

            string[] policyScopes = policy.Scopes.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            foreach (string scope in policyScopes)
            {
                if (requestedScopes.Contains(scope, StringComparer.OrdinalIgnoreCase))
                    grantedScopes.Add(scope);
            }
        }

        bool allGranted = requestedScopes.All(s => grantedScopes.Contains(s));

        if (allGranted)
        {
            await _events.PublishAsync(new DomainEvent(
                Guid.NewGuid(), EventType.UmaRptIssued, tenantId,
                ActorType.User, claimantSub, "UmaPermissionTicket", ticket.Id.ToString(),
                DateTimeOffset.UtcNow, null, null), ct);
        }
        else
        {
            await _events.PublishAsync(new DomainEvent(
                Guid.NewGuid(), EventType.UmaRptDenied, tenantId,
                ActorType.User, claimantSub, "UmaPermissionTicket", ticket.Id.ToString(),
                DateTimeOffset.UtcNow, null, null), ct);
        }

        return new UmaPolicyEvaluationResult(allGranted, grantedScopes.ToList(), false, null);
    }

    private static bool MatchesClaimant(UmaPolicy policy, string? claimantSub, IDictionary<string, string>? claimantClaims)
    {
        if (string.IsNullOrEmpty(policy.ClaimantConditionsJson))
            return true; // No conditions = open policy

        Dictionary<string, string>? conditions;
        try
        {
            conditions = JsonSerializer.Deserialize<Dictionary<string, string>>(policy.ClaimantConditionsJson);
        }
        catch
        {
            return false;
        }

        if (conditions is null || conditions.Count == 0)
            return true;

        foreach ((string key, string value) in conditions)
        {
            if (key.Equals("sub", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.Equals(claimantSub, value, StringComparison.OrdinalIgnoreCase))
                    return false;
                continue;
            }

            if (claimantClaims is null || !claimantClaims.TryGetValue(key, out string? claimValue))
                return false;

            // Wildcard match (e.g., "*@example.com")
            if (value.StartsWith('*'))
            {
                if (!claimValue.EndsWith(value[1..], StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            else if (!string.Equals(claimValue, value, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }
}
