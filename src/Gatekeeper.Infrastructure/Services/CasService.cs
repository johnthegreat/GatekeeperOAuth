using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Implements CAS (Central Authentication Service) protocol v2/v3 with service ticket
/// issuance, one-time validation, proxy tickets, and single logout.
/// </summary>
public sealed class CasService : ICasService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _events;
    private readonly ILogger<CasService> _logger;

    public CasService(GatekeeperDbContext db, IEventPublisher events, ILogger<CasService> logger)
    {
        _db = db;
        _events = events;
        _logger = logger;
    }

    public async Task<string> IssueServiceTicketAsync(Guid tenantId, Guid userId, string serviceUrl, CancellationToken ct)
    {
        string ticketValue = $"ST-{Convert.ToHexString(RandomNumberGenerator.GetBytes(20))}";
        string ticketHash = ComputeHash(ticketValue);

        var ticket = new CasServiceTicket
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Ticket = ticketHash, // Store hash, not plaintext
            TicketHash = ticketHash,
            UserId = userId,
            ServiceUrl = serviceUrl,
            IsConsumed = false,
            IsProxy = false,
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5)
        };

        _db.CasServiceTickets.Add(ticket);
        await _db.SaveChangesAsync(ct);

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.CasServiceTicketIssued, tenantId,
            ActorType.User, userId.ToString(), "CasServiceTicket", ticket.Id.ToString(),
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["serviceUrl"] = serviceUrl
            }), ct);

        _logger.LogInformation("CAS service ticket issued for user {UserId} to service {ServiceUrl}", userId, serviceUrl);
        return ticketValue;
    }

    public async Task<CasValidationResult> ValidateTicketAsync(Guid tenantId, string ticket, string serviceUrl, CancellationToken ct)
    {
        return await ValidateTicketInternalAsync(tenantId, ticket, serviceUrl, includeAttributes: false, ct);
    }

    public async Task<CasValidationResult> ValidateTicketV3Async(Guid tenantId, string ticket, string serviceUrl, CancellationToken ct)
    {
        return await ValidateTicketInternalAsync(tenantId, ticket, serviceUrl, includeAttributes: true, ct);
    }

    public async Task<string?> IssueProxyTicketAsync(Guid tenantId, string proxyGrantingTicket, string targetService, CancellationToken ct)
    {
        // Find the proxy-granting ticket (stored as a non-consumed, non-proxy ticket)
        string pgtHash = ComputeHash(proxyGrantingTicket);
        CasServiceTicket? pgt = await _db.CasServiceTickets
            .Where(t => t.TenantId == tenantId && t.TicketHash == pgtHash && !t.IsConsumed && t.ExpiresAt > DateTimeOffset.UtcNow)
            .FirstOrDefaultAsync(ct);

        if (pgt is null)
            return null;

        string ptValue = $"PT-{Convert.ToHexString(RandomNumberGenerator.GetBytes(20))}";
        string ptHash = ComputeHash(ptValue);

        var proxyTicket = new CasServiceTicket
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Ticket = ptHash,
            TicketHash = ptHash,
            UserId = pgt.UserId,
            ServiceUrl = targetService,
            IsConsumed = false,
            IsProxy = true,
            ProxyGrantingTicketId = pgt.Id,
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5)
        };

        _db.CasServiceTickets.Add(proxyTicket);
        await _db.SaveChangesAsync(ct);

        return ptValue;
    }

    public async Task LogoutAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        // Invalidate all active CAS tickets for the user
        List<CasServiceTicket> activeTickets = await _db.CasServiceTickets
            .Where(t => t.TenantId == tenantId && t.UserId == userId && !t.IsConsumed && t.ExpiresAt > DateTimeOffset.UtcNow)
            .ToListAsync(ct);

        foreach (CasServiceTicket ticket in activeTickets)
        {
            ticket.IsConsumed = true;
        }

        await _db.SaveChangesAsync(ct);

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.CasSloInitiated, tenantId,
            ActorType.User, userId.ToString(), "CasSession", null,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["ticketsInvalidated"] = activeTickets.Count
            }), ct);

        _logger.LogInformation("CAS SLO completed for user {UserId}, {Count} tickets invalidated", userId, activeTickets.Count);
    }

    private async Task<CasValidationResult> ValidateTicketInternalAsync(
        Guid tenantId, string ticket, string serviceUrl, bool includeAttributes, CancellationToken ct)
    {
        string ticketHash = ComputeHash(ticket);

        CasServiceTicket? st = await _db.CasServiceTickets
            .Where(t => t.TenantId == tenantId && t.TicketHash == ticketHash && !t.IsConsumed && t.ExpiresAt > DateTimeOffset.UtcNow)
            .FirstOrDefaultAsync(ct);

        if (st is null)
        {
            return new CasValidationResult(false, null, "INVALID_TICKET", null);
        }

        // Verify service URL matches
        if (!string.Equals(st.ServiceUrl, serviceUrl, StringComparison.OrdinalIgnoreCase))
        {
            return new CasValidationResult(false, null, "INVALID_SERVICE", null);
        }

        // Consume the ticket (one-time use)
        st.IsConsumed = true;
        await _db.SaveChangesAsync(ct);

        // Look up the user
        User? user = await _db.Users
            .Where(u => u.Id == st.UserId && u.TenantId == tenantId)
            .FirstOrDefaultAsync(ct);

        if (user is null)
        {
            return new CasValidationResult(false, null, "INVALID_TICKET", null);
        }

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.CasServiceTicketValidated, tenantId,
            ActorType.User, user.Id.ToString(), "CasServiceTicket", st.Id.ToString(),
            DateTimeOffset.UtcNow, null, null), ct);

        IDictionary<string, string>? attributes = null;
        if (includeAttributes)
        {
            attributes = new Dictionary<string, string>
            {
                ["uid"] = user.Id.ToString(),
                ["username"] = user.Username,
                ["email"] = user.Email ?? ""
            };

            // Load user roles for attribute release
            List<string> roleNames = await _db.UserRoles
                .Where(ur => ur.UserId == user.Id)
                .Join(_db.Roles, ur => ur.RoleId, r => r.Id, (_, r) => r.Name)
                .ToListAsync(ct);

            if (roleNames.Count > 0)
            {
                attributes["roles"] = string.Join(",", roleNames);
            }
        }

        return new CasValidationResult(true, user.Username, null, attributes);
    }

    private static string ComputeHash(string value)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return Convert.ToBase64String(hash);
    }
}
