using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a single delivery attempt for a webhook event.
/// </summary>
public sealed class WebhookDelivery
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the webhook.</summary>
    public Guid WebhookId { get; set; }

    /// <summary>Type of event that triggered this delivery.</summary>
    public EventType EventType { get; set; }

    /// <summary>JSON payload sent to the webhook endpoint.</summary>
    public string Payload { get; set; } = string.Empty;

    /// <summary>HTTP status code returned by the webhook endpoint.</summary>
    public int? ResponseStatusCode { get; set; }

    /// <summary>Response body returned by the webhook endpoint.</summary>
    public string? ResponseBody { get; set; }

    /// <summary>Current delivery status.</summary>
    public WebhookDeliveryStatus Status { get; set; }

    /// <summary>Number of delivery attempts made.</summary>
    public int Attempts { get; set; }

    /// <summary>Timestamp for the next retry attempt.</summary>
    public DateTimeOffset? NextRetryAt { get; set; }

    /// <summary>Timestamp when the delivery was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when the delivery completed (success or final failure).</summary>
    public DateTimeOffset? CompletedAt { get; set; }

    /// <summary>Navigation to webhook.</summary>
    public Webhook Webhook { get; set; } = null!;
}
