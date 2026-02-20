namespace Gatekeeper.Server.Configuration;

/// <summary>
/// OpenTelemetry configuration options.
/// </summary>
public sealed class TelemetryOptions
{
    /// <summary>OTLP exporter endpoint (e.g., http://localhost:4317). If empty, telemetry is disabled.</summary>
    public string OtlpEndpoint { get; set; } = string.Empty;
}
