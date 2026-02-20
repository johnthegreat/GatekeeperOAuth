using OpenTelemetry.Resources;
using OpenTelemetry.Trace;

namespace Gatekeeper.Server.Configuration;

/// <summary>
/// Extension methods for configuring OpenTelemetry distributed tracing.
/// </summary>
public static class OpenTelemetryExtensions
{
    // Activity source names for different subsystems
    public const string AuthActivitySourceName = "Gatekeeper.Auth";
    public const string TokensActivitySourceName = "Gatekeeper.Tokens";
    public const string SessionsActivitySourceName = "Gatekeeper.Sessions";

    /// <summary>
    /// Adds OpenTelemetry tracing with OTLP exporter.
    /// </summary>
    public static IServiceCollection AddGatekeeperTelemetry(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        string? otlpEndpoint = configuration["GATEKEEPER:Telemetry:OtlpEndpoint"];
        bool telemetryEnabled = !string.IsNullOrWhiteSpace(otlpEndpoint);

        if (!telemetryEnabled)
        {
            // Telemetry disabled - skip registration
            return services;
        }

        services.AddOpenTelemetry()
            .ConfigureResource(resource => resource
                .AddService(
                    serviceName: "gatekeeper",
                    serviceVersion: typeof(Program).Assembly.GetName().Version?.ToString() ?? "1.0.0"))
            .WithTracing(tracing => tracing
                .AddAspNetCoreInstrumentation(options =>
                {
                    // Filter out health check endpoints from traces
                    options.Filter = httpContext =>
                    {
                        string path = httpContext.Request.Path.Value ?? string.Empty;
                        return !path.StartsWith("/health", StringComparison.OrdinalIgnoreCase);
                    };

                    // Enrich spans with additional context
                    options.EnrichWithHttpRequest = (activity, httpRequest) =>
                    {
                        activity.SetTag("http.client_ip", httpRequest.HttpContext.Connection.RemoteIpAddress?.ToString());
                    };

                    options.EnrichWithHttpResponse = (activity, httpResponse) =>
                    {
                        activity.SetTag("http.response.status_code", httpResponse.StatusCode);
                    };
                })
                .AddSource(AuthActivitySourceName)
                .AddSource(TokensActivitySourceName)
                .AddSource(SessionsActivitySourceName)
                .AddOtlpExporter(otlpOptions =>
                {
                    otlpOptions.Endpoint = new Uri(otlpEndpoint!);
                }));

        return services;
    }
}
