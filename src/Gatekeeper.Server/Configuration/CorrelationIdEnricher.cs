using Serilog.Core;
using Serilog.Events;

namespace Gatekeeper.Server.Configuration;

/// <summary>
/// Serilog enricher that adds the current request's correlation ID to every log event.
/// The correlation ID is set by <see cref="Middleware.CorrelationIdMiddleware"/>.
/// </summary>
public sealed class CorrelationIdEnricher : ILogEventEnricher
{
    private readonly IHttpContextAccessor _httpContextAccessor;

    public CorrelationIdEnricher(IHttpContextAccessor httpContextAccessor)
    {
        _httpContextAccessor = httpContextAccessor;
    }

    public void Enrich(LogEvent logEvent, ILogEventPropertyFactory propertyFactory)
    {
        HttpContext? httpContext = _httpContextAccessor.HttpContext;
        if (httpContext is null)
            return;

        if (httpContext.Items.TryGetValue("CorrelationId", out object? value) && value is string correlationId)
        {
            LogEventProperty property = propertyFactory.CreateProperty("CorrelationId", correlationId);
            logEvent.AddPropertyIfAbsent(property);
        }
    }
}
