namespace Gatekeeper.Core.Models;

/// <summary>
/// A UMA 2.0 permission ticket representing a set of requested permissions.
/// </summary>
public sealed class UmaPermissionTicket
{
    /// <summary>Unique ticket identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant scope.</summary>
    public Guid TenantId { get; set; }

    /// <summary>The opaque ticket string returned to the client.</summary>
    public string Ticket { get; set; } = string.Empty;

    /// <summary>Resource ID the permission is for.</summary>
    public Guid ResourceId { get; set; }

    /// <summary>Comma-separated requested scopes.</summary>
    public string Scopes { get; set; } = string.Empty;

    /// <summary>Client ID that requested the permission.</summary>
    public Guid ClientId { get; set; }

    /// <summary>When the ticket was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>When the ticket expires.</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Whether this ticket has been consumed (exchanged for an RPT).</summary>
    public bool IsConsumed { get; set; }
}
