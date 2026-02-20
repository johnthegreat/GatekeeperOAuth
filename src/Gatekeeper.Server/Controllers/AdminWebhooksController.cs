using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for webhook management, delivery tracking, and testing.
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/webhooks")]
public sealed class AdminWebhooksController : ControllerBase
{
    private readonly IWebhookService _webhookService;
    private readonly ITenantProvider _tenantProvider;

    public AdminWebhooksController(
        IWebhookService webhookService,
        ITenantProvider tenantProvider)
    {
        _webhookService = webhookService;
        _tenantProvider = tenantProvider;
    }

    // ── Webhook CRUD (3.40) ───────────────────────────────────────

    /// <summary>Lists webhooks with pagination.</summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<Webhook> webhooks = await _webhookService.ListAsync(tenantId, page, pageSize, ct);
        return Ok(webhooks.Select(MapToResponse));
    }

    /// <summary>Gets a webhook by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        Webhook? webhook = await _webhookService.FindByIdAsync(id, ct);
        if (webhook is null)
            return NotFound(ProblemDetailsFor(404, "Webhook not found."));
        return Ok(MapToResponse(webhook));
    }

    /// <summary>Creates a new webhook. Returns the signing secret once.</summary>
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateWebhookRequest request, CancellationToken ct)
    {
        var webhook = new Webhook
        {
            Url = request.Url,
            EventTypes = request.EventTypes ?? string.Empty,
            Description = request.Description
        };

        (Webhook created, string plaintextSecret) = await _webhookService.CreateAsync(webhook, ct);

        return CreatedAtAction(
            nameof(GetById),
            new { id = created.Id },
            new
            {
                webhook = MapToResponse(created),
                secret = plaintextSecret,
                message = "Store the secret securely - it will not be shown again."
            });
    }

    /// <summary>Updates an existing webhook.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(
        Guid id, [FromBody] UpdateWebhookRequest request, CancellationToken ct)
    {
        Webhook? existing = await _webhookService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Webhook not found."));

        if (request.Url is not null) existing.Url = request.Url;
        if (request.EventTypes is not null) existing.EventTypes = request.EventTypes;
        if (request.IsActive.HasValue) existing.IsActive = request.IsActive.Value;
        if (request.Description is not null) existing.Description = request.Description;

        Webhook updated = await _webhookService.UpdateAsync(existing, ct);
        return Ok(MapToResponse(updated));
    }

    /// <summary>Deletes a webhook.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        try
        {
            await _webhookService.DeleteAsync(id, ct);
            return NoContent();
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    // ── Delivery Tracking + Test (3.42) ───────────────────────────

    /// <summary>Lists delivery history for a webhook.</summary>
    [HttpGet("{id:guid}/deliveries")]
    public async Task<IActionResult> ListDeliveries(
        Guid id,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        Webhook? webhook = await _webhookService.FindByIdAsync(id, ct);
        if (webhook is null)
            return NotFound(ProblemDetailsFor(404, "Webhook not found."));

        IReadOnlyList<WebhookDelivery> deliveries =
            await _webhookService.ListDeliveriesAsync(id, page, pageSize, ct);

        return Ok(deliveries.Select(MapDeliveryToResponse));
    }

    /// <summary>Sends a test delivery to a webhook.</summary>
    [HttpPost("{id:guid}/test")]
    public async Task<IActionResult> SendTest(Guid id, CancellationToken ct)
    {
        try
        {
            WebhookDelivery delivery = await _webhookService.SendTestAsync(id, ct);
            return Ok(MapDeliveryToResponse(delivery));
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    /// <summary>Retries a failed delivery.</summary>
    [HttpPost("deliveries/{deliveryId:guid}/retry")]
    public async Task<IActionResult> RetryDelivery(Guid deliveryId, CancellationToken ct)
    {
        try
        {
            await _webhookService.RetryDeliveryAsync(deliveryId, ct);
            return Ok(new { message = "Delivery retry initiated." });
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static object MapToResponse(Webhook w) => new
    {
        w.Id,
        w.TenantId,
        w.Url,
        EventTypes = w.EventTypes?.Split(',', StringSplitOptions.RemoveEmptyEntries) ?? [],
        w.IsActive,
        w.Description,
        w.CreatedAt,
        w.UpdatedAt
    };

    private static object MapDeliveryToResponse(WebhookDelivery d) => new
    {
        d.Id,
        d.WebhookId,
        EventType = d.EventType.ToString(),
        d.Payload,
        d.ResponseStatusCode,
        d.ResponseBody,
        Status = d.Status.ToString(),
        d.Attempts,
        d.NextRetryAt,
        d.CreatedAt,
        d.CompletedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status == 404 ? "Not Found" : "Error",
        status,
        detail
    };
}

/// <summary>Request DTO for creating a webhook.</summary>
public sealed record CreateWebhookRequest
{
    public string Url { get; init; } = string.Empty;
    public string? EventTypes { get; init; }
    public string? Description { get; init; }
}

/// <summary>Request DTO for updating a webhook.</summary>
public sealed record UpdateWebhookRequest
{
    public string? Url { get; init; }
    public string? EventTypes { get; init; }
    public bool? IsActive { get; init; }
    public string? Description { get; init; }
}
