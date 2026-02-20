using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Device authorization code (RFC 8628). Used for TV/IoT device flows.
/// </summary>
public sealed class DeviceCode
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant context.</summary>
    public Guid TenantId { get; set; }

    /// <summary>SHA-256 hash of the device code.</summary>
    public string DeviceCodeHash { get; set; } = string.Empty;

    /// <summary>User-facing code displayed on the device.</summary>
    public string UserCode { get; set; } = string.Empty;

    /// <summary>FK to the client.</summary>
    public Guid ClientId { get; set; }

    /// <summary>FK to the user who authorized (null until authorized).</summary>
    public Guid? UserId { get; set; }

    /// <summary>Space-separated requested scopes.</summary>
    public string Scopes { get; set; } = string.Empty;

    /// <summary>Current status of the device code.</summary>
    public DeviceCodeStatus Status { get; set; }

    /// <summary>When this device code expires.</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Minimum polling interval in seconds.</summary>
    public int Interval { get; set; }

    /// <summary>Last time the device polled for authorization.</summary>
    public DateTimeOffset? LastPolledAt { get; set; }

    /// <summary>Timestamp when the device code was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to client.</summary>
    public Client Client { get; set; } = null!;

    /// <summary>Navigation to user (null until authorized).</summary>
    public User? User { get; set; }

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;
}
