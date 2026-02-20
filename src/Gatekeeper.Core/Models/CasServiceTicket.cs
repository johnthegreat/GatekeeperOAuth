namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a CAS (Central Authentication Service) service ticket.
/// Service tickets are one-time-use tokens that validate a user's authentication
/// for a specific service URL.
/// </summary>
public sealed class CasServiceTicket
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant that owns this ticket.</summary>
    public Guid TenantId { get; set; }

    /// <summary>The CAS ticket string (ST-xxxxx format).</summary>
    public string Ticket { get; set; } = string.Empty;

    /// <summary>SHA-256 hash of the ticket for storage (never store plaintext).</summary>
    public string TicketHash { get; set; } = string.Empty;

    /// <summary>The user who was authenticated.</summary>
    public Guid UserId { get; set; }

    /// <summary>The service URL this ticket is valid for.</summary>
    public string ServiceUrl { get; set; } = string.Empty;

    /// <summary>Whether this ticket has been consumed (validated once).</summary>
    public bool IsConsumed { get; set; }

    /// <summary>Whether this is a proxy ticket (PT-xxxxx).</summary>
    public bool IsProxy { get; set; }

    /// <summary>The proxy-granting ticket ID, if this was issued via proxy.</summary>
    public Guid? ProxyGrantingTicketId { get; set; }

    /// <summary>When the ticket was issued.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>When the ticket expires.</summary>
    public DateTimeOffset ExpiresAt { get; set; }
}
