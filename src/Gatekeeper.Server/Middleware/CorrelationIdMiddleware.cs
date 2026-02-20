namespace Gatekeeper.Server.Middleware;

/// <summary>
/// Ensures every request has a correlation ID for distributed tracing.
/// Reads from the <c>X-Correlation-ID</c> request header if present,
/// otherwise generates a new one. Sets it on the response header and
/// stores it in <see cref="HttpContext.Items"/> for downstream use
/// (Serilog enricher, audit logging, error responses).
/// </summary>
public sealed class CorrelationIdMiddleware
{
    /// <summary>Header name used for correlation ID propagation.</summary>
    public const string HeaderName = "X-Correlation-ID";

    private readonly RequestDelegate _next;

    public CorrelationIdMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public Task InvokeAsync(HttpContext context)
    {
        string correlationId = context.Request.Headers[HeaderName].FirstOrDefault()
            ?? Guid.NewGuid().ToString("N");

        context.Items["CorrelationId"] = correlationId;
        context.Response.OnStarting(() =>
        {
            context.Response.Headers[HeaderName] = correlationId;
            return Task.CompletedTask;
        });

        return _next(context);
    }
}
