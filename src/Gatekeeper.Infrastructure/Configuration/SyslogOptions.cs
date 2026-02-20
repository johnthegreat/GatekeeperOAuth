namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration options for RFC 5424 syslog forwarding of audit events.
/// Bound from the <c>GATEKEEPER:Syslog</c> configuration section.
/// </summary>
public sealed class SyslogOptions
{
    /// <summary>Configuration section name for binding.</summary>
    public const string SectionName = "GATEKEEPER:Syslog";

    /// <summary>
    /// Target syslog server endpoint in <c>host:port</c> format.
    /// When <c>null</c> or empty, syslog forwarding is disabled.
    /// Example: <c>"siem.corp.example.com:514"</c>.
    /// </summary>
    public string? Endpoint { get; set; }

    /// <summary>
    /// Transport protocol for syslog messages.
    /// Accepted values: <c>"udp"</c> (default) or <c>"tcp"</c>.
    /// </summary>
    public string Protocol { get; set; } = "udp";

    /// <summary>
    /// APP-NAME field in RFC 5424 HEADER. Identifies this application in the syslog stream.
    /// Default: <c>"gatekeeper"</c>.
    /// </summary>
    public string AppName { get; set; } = "gatekeeper";

    /// <summary>
    /// Syslog facility name. Must be one of the standard syslog facility names
    /// (e.g. <c>"local0"</c> through <c>"local7"</c>, <c>"auth"</c>, <c>"daemon"</c>).
    /// Default: <c>"local0"</c>.
    /// </summary>
    public string Facility { get; set; } = "local0";
}
