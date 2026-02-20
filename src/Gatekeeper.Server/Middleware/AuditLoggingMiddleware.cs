using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;

namespace Gatekeeper.Server.Middleware;

/// <summary>
/// Captures request metadata and publishes a RequestProcessed audit event
/// after each request completes. Enriches the event with correlation ID,
/// IP address, user agent, request path, method, and HTTP status.
/// </summary>
public sealed class AuditLoggingMiddleware
{
    private readonly RequestDelegate _next;

    public AuditLoggingMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context, IAuditSink auditSink)
    {
        await _next(context);

        string? correlationId = context.Items.TryGetValue("CorrelationId", out object? cid)
            ? cid?.ToString()
            : null;

        string ip = context.Request.Headers["X-Forwarded-For"].FirstOrDefault()
            ?? context.Connection.RemoteIpAddress?.ToString()
            ?? "unknown";

        string? userAgent = context.Request.Headers.UserAgent.FirstOrDefault();
        string method = context.Request.Method;
        string path = context.Request.Path.Value ?? "/";
        int statusCode = context.Response.StatusCode;

        var data = new Dictionary<string, object>
        {
            ["IpAddress"] = ip,
            ["UserAgent"] = userAgent ?? "",
            ["Method"] = method,
            ["Path"] = path,
            ["StatusCode"] = statusCode
        };

        var domainEvent = new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.RequestProcessed,
            TenantId: null,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: null,
            TargetId: null,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: correlationId,
            Data: data);

        await auditSink.WriteAsync(domainEvent, context.RequestAborted);
    }
}
