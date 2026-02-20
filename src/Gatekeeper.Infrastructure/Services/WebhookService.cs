using System.Security.Cryptography;
using System.Text;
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
/// Manages webhooks, event dispatch, and delivery tracking.
/// </summary>
public sealed class WebhookService : IWebhookService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<WebhookService> _logger;

    public WebhookService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        IHttpClientFactory httpClientFactory,
        ILogger<WebhookService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    // ── CRUD (Task 3.39) ──────────────────────────────────────────

    /// <inheritdoc />
    public async Task<Webhook?> FindByIdAsync(Guid id, CancellationToken ct)
    {
        return await _db.Webhooks.FirstOrDefaultAsync(w => w.Id == id, ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Webhook>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct)
    {
        return await _db.Webhooks
            .Where(w => w.TenantId == tenantId)
            .OrderByDescending(w => w.CreatedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<(Webhook Webhook, string PlaintextSecret)> CreateAsync(Webhook webhook, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        byte[] secretBytes = RandomNumberGenerator.GetBytes(32);
        string plaintextSecret = "whsec_" + Convert.ToBase64String(secretBytes);
        string secretHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(plaintextSecret)));

        webhook.Id = Guid.NewGuid();
        webhook.TenantId = tenantId;
        webhook.Secret = secretHash;
        webhook.IsActive = true;
        webhook.CreatedAt = DateTimeOffset.UtcNow;
        webhook.UpdatedAt = DateTimeOffset.UtcNow;

        _db.Webhooks.Add(webhook);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created webhook {WebhookId} for {Url}", webhook.Id, webhook.Url);

        return (webhook, plaintextSecret);
    }

    /// <inheritdoc />
    public async Task<Webhook> UpdateAsync(Webhook webhook, CancellationToken ct)
    {
        webhook.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);
        _logger.LogInformation("Updated webhook {WebhookId}", webhook.Id);
        return webhook;
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        Webhook? webhook = await _db.Webhooks.FindAsync([id], ct)
            ?? throw new InvalidOperationException("Webhook not found.");
        _db.Webhooks.Remove(webhook);
        await _db.SaveChangesAsync(ct);
        _logger.LogInformation("Deleted webhook {WebhookId}", id);
    }

    // ── Dispatch (Task 3.41) ──────────────────────────────────────

    /// <inheritdoc />
    public async Task DispatchEventAsync(Guid tenantId, EventType eventType, string payload, CancellationToken ct)
    {
        string eventTypeName = eventType.ToString();

        List<Webhook> webhooks = await _db.Webhooks
            .Where(w => w.TenantId == tenantId && w.IsActive)
            .ToListAsync(ct);

        List<Webhook> matching = webhooks
            .Where(w => string.IsNullOrEmpty(w.EventTypes) ||
                        w.EventTypes.Split(',', StringSplitOptions.RemoveEmptyEntries)
                            .Contains(eventTypeName))
            .ToList();

        foreach (Webhook webhook in matching)
        {
            var delivery = new WebhookDelivery
            {
                Id = Guid.NewGuid(),
                WebhookId = webhook.Id,
                EventType = eventType,
                Payload = payload,
                Status = WebhookDeliveryStatus.Pending,
                Attempts = 0,
                CreatedAt = DateTimeOffset.UtcNow
            };

            _db.WebhookDeliveries.Add(delivery);
            await _db.SaveChangesAsync(ct);

            await AttemptDeliveryAsync(webhook, delivery, ct);
        }
    }

    // ── Delivery Tracking (Task 3.42) ─────────────────────────────

    /// <inheritdoc />
    public async Task<WebhookDelivery> SendTestAsync(Guid webhookId, CancellationToken ct)
    {
        Webhook webhook = await _db.Webhooks.FirstOrDefaultAsync(w => w.Id == webhookId, ct)
            ?? throw new InvalidOperationException("Webhook not found.");

        string testPayload = JsonSerializer.Serialize(new
        {
            @event = "test",
            timestamp = DateTimeOffset.UtcNow,
            message = "This is a test webhook delivery."
        });

        var delivery = new WebhookDelivery
        {
            Id = Guid.NewGuid(),
            WebhookId = webhookId,
            EventType = EventType.AdminActionPerformed,
            Payload = testPayload,
            Status = WebhookDeliveryStatus.Pending,
            Attempts = 0,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.WebhookDeliveries.Add(delivery);
        await _db.SaveChangesAsync(ct);

        await AttemptDeliveryAsync(webhook, delivery, ct);

        return delivery;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<WebhookDelivery>> ListDeliveriesAsync(
        Guid webhookId, int page, int pageSize, CancellationToken ct)
    {
        return await _db.WebhookDeliveries
            .Where(d => d.WebhookId == webhookId)
            .OrderByDescending(d => d.CreatedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task RetryDeliveryAsync(Guid deliveryId, CancellationToken ct)
    {
        WebhookDelivery delivery = await _db.WebhookDeliveries
            .FirstOrDefaultAsync(d => d.Id == deliveryId, ct)
            ?? throw new InvalidOperationException("Delivery not found.");

        Webhook webhook = await _db.Webhooks
            .FirstOrDefaultAsync(w => w.Id == delivery.WebhookId, ct)
            ?? throw new InvalidOperationException("Webhook not found.");

        delivery.Status = WebhookDeliveryStatus.Pending;
        await _db.SaveChangesAsync(ct);

        await AttemptDeliveryAsync(webhook, delivery, ct);
    }

    // ── Internal ──────────────────────────────────────────────────

    private async Task AttemptDeliveryAsync(Webhook webhook, WebhookDelivery delivery, CancellationToken ct)
    {
        const int maxAttempts = 5;
        delivery.Attempts++;

        try
        {
            using HttpClient client = _httpClientFactory.CreateClient("WebhookDelivery");
            client.Timeout = TimeSpan.FromSeconds(10);

            string signature = ComputeHmacSignature(delivery.Payload ?? "", webhook.Secret);

            using var request = new HttpRequestMessage(HttpMethod.Post, webhook.Url);
            request.Content = new StringContent(delivery.Payload ?? "", Encoding.UTF8, "application/json");
            request.Headers.Add("X-Webhook-Signature", signature);
            request.Headers.Add("X-Webhook-Id", webhook.Id.ToString());
            request.Headers.Add("X-Webhook-Event", delivery.EventType.ToString());

            using HttpResponseMessage response = await client.SendAsync(request, ct);

            delivery.ResponseStatusCode = (int)response.StatusCode;
            delivery.ResponseBody = await response.Content.ReadAsStringAsync(ct);

            if (response.IsSuccessStatusCode)
            {
                delivery.Status = WebhookDeliveryStatus.Success;
                delivery.CompletedAt = DateTimeOffset.UtcNow;
            }
            else
            {
                HandleFailure(delivery, maxAttempts);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Webhook delivery {DeliveryId} attempt {Attempt} failed",
                delivery.Id, delivery.Attempts);
            delivery.ResponseBody = ex.Message;
            HandleFailure(delivery, maxAttempts);
        }

        await _db.SaveChangesAsync(ct);
    }

    private static void HandleFailure(WebhookDelivery delivery, int maxAttempts)
    {
        if (delivery.Attempts >= maxAttempts)
        {
            delivery.Status = WebhookDeliveryStatus.Failed;
            delivery.CompletedAt = DateTimeOffset.UtcNow;
        }
        else
        {
            int delaySeconds = (int)Math.Pow(2, delivery.Attempts);
            delivery.NextRetryAt = DateTimeOffset.UtcNow.AddSeconds(delaySeconds);
            delivery.Status = WebhookDeliveryStatus.Pending;
        }
    }

    private static string ComputeHmacSignature(string payload, string secretHash)
    {
        byte[] keyBytes = Encoding.UTF8.GetBytes(secretHash);
        byte[] payloadBytes = Encoding.UTF8.GetBytes(payload);
        byte[] hash = HMACSHA256.HashData(keyBytes, payloadBytes);
        return "sha256=" + Convert.ToHexString(hash).ToLowerInvariant();
    }
}
