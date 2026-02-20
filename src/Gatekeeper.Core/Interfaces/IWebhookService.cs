using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for managing webhooks, dispatching events, and tracking deliveries.
/// </summary>
public interface IWebhookService
{
    /// <summary>Finds a webhook by its unique identifier.</summary>
    Task<Webhook?> FindByIdAsync(Guid id, CancellationToken ct);

    /// <summary>Lists webhooks for a tenant with pagination.</summary>
    Task<IReadOnlyList<Webhook>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct);

    /// <summary>Creates a new webhook. Returns the webhook with the plaintext secret (shown once).</summary>
    Task<(Webhook Webhook, string PlaintextSecret)> CreateAsync(Webhook webhook, CancellationToken ct);

    /// <summary>Updates an existing webhook.</summary>
    Task<Webhook> UpdateAsync(Webhook webhook, CancellationToken ct);

    /// <summary>Deletes a webhook by its identifier.</summary>
    Task DeleteAsync(Guid id, CancellationToken ct);

    /// <summary>Dispatches an event to all matching active webhooks for the tenant.</summary>
    Task DispatchEventAsync(Guid tenantId, EventType eventType, string payload, CancellationToken ct);

    /// <summary>Sends a test delivery to a specific webhook.</summary>
    Task<WebhookDelivery> SendTestAsync(Guid webhookId, CancellationToken ct);

    /// <summary>Lists delivery history for a webhook with pagination.</summary>
    Task<IReadOnlyList<WebhookDelivery>> ListDeliveriesAsync(Guid webhookId, int page, int pageSize, CancellationToken ct);

    /// <summary>Retries a failed delivery.</summary>
    Task RetryDeliveryAsync(Guid deliveryId, CancellationToken ct);
}
