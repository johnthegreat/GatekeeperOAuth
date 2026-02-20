namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a webhook subscription for event notifications.
/// </summary>
public sealed class Webhook
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this webhook belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>URL to deliver webhook payloads to.</summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>Hashed secret used to sign webhook payloads.</summary>
    public string Secret { get; set; } = string.Empty;

    /// <summary>Comma-separated list of event types this webhook subscribes to.</summary>
    public string EventTypes { get; set; } = string.Empty;

    /// <summary>Whether this webhook is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>Optional description of the webhook.</summary>
    public string? Description { get; set; }

    /// <summary>Timestamp when the webhook was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when the webhook was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;

    /// <summary>Delivery history for this webhook.</summary>
    public List<WebhookDelivery> Deliveries { get; set; } = [];
}
