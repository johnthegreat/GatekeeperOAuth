using System.Text;
using System.Text.Json;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoint that streams real-time domain events as Server-Sent Events (SSE).
/// Clients connect and receive a continuous stream of all domain events as they occur.
/// Supports the <c>Last-Event-ID</c> header for reconnection (events after a given ID
/// are not replayed from storage in this implementation — the ID is tracked per-stream
/// and clients resume from the next published event).
/// </summary>
[ApiController]
[Route("api/v1/admin/events")]
public sealed class EventStreamController : ControllerBase
{
    private readonly IEventStreamService _eventStreamService;
    private readonly ILogger<EventStreamController> _logger;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    /// <summary>
    /// Initializes a new instance of <see cref="EventStreamController"/>.
    /// </summary>
    public EventStreamController(
        IEventStreamService eventStreamService,
        ILogger<EventStreamController> logger)
    {
        _eventStreamService = eventStreamService;
        _logger = logger;
    }

    /// <summary>
    /// Streams real-time domain events as Server-Sent Events (SSE).
    /// </summary>
    /// <remarks>
    /// Connect with an <c>Accept: text/event-stream</c> header.
    /// Each event is emitted with the following SSE fields:
    /// <list type="bullet">
    ///   <item><description><c>id:</c> — correlation ID (or event GUID if no correlation ID)</description></item>
    ///   <item><description><c>event:</c> — domain event type name (e.g. <c>UserLoginSucceeded</c>)</description></item>
    ///   <item><description><c>data:</c> — JSON-serialized <see cref="DomainEvent"/></description></item>
    /// </list>
    /// The connection stays open until the client disconnects or the server shuts down.
    /// The <c>Last-Event-ID</c> header is accepted but not used to replay missed events;
    /// it is logged for diagnostics.
    /// </remarks>
    [HttpGet("stream")]
    public async Task Stream(CancellationToken ct)
    {
        // Log reconnection hint for observability.
        if (Request.Headers.TryGetValue("Last-Event-ID", out Microsoft.Extensions.Primitives.StringValues lastId)
            && !string.IsNullOrWhiteSpace(lastId))
        {
            _logger.LogInformation("SSE client reconnecting after event id {LastEventId}", lastId.ToString());
        }

        Response.Headers.ContentType = "text/event-stream";
        Response.Headers.CacheControl = "no-cache";
        Response.Headers.Append("X-Accel-Buffering", "no"); // Disable nginx buffering

        // Disable response buffering for true streaming.
        await Response.Body.FlushAsync(ct);

        _logger.LogDebug("SSE client connected from {RemoteIp}", HttpContext.Connection.RemoteIpAddress);

        try
        {
            await foreach (DomainEvent domainEvent in _eventStreamService.SubscribeAsync(ct))
            {
                await WriteSseEventAsync(domainEvent, ct);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Client disconnected — normal termination.
            _logger.LogDebug("SSE client disconnected");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error in SSE stream");
        }
    }

    // ── Private helpers ──────────────────────────────────────────────

    private async Task WriteSseEventAsync(DomainEvent domainEvent, CancellationToken ct)
    {
        string id = domainEvent.CorrelationId ?? domainEvent.Id.ToString();
        string eventName = domainEvent.EventType.ToString();
        string json = JsonSerializer.Serialize(domainEvent, JsonOptions);

        string sseMessage =
            $"id: {id}\n" +
            $"event: {eventName}\n" +
            $"data: {json}\n\n";

        byte[] bytes = Encoding.UTF8.GetBytes(sseMessage);
        await Response.Body.WriteAsync(bytes, ct);
        await Response.Body.FlushAsync(ct);
    }
}
