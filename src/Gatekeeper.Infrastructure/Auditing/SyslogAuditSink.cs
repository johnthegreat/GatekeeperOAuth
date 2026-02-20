using System.Net;
using System.Net.Sockets;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.Auditing;

/// <summary>
/// <see cref="IAuditSink"/> implementation that forwards audit events to a remote syslog
/// server using RFC 5424 format. Supports both UDP and TCP transports.
/// Non-blocking: send failures are logged and swallowed so a SIEM outage does not
/// affect the primary audit pipeline.
/// </summary>
public sealed class SyslogAuditSink : IAuditSink, IDisposable
{
    private readonly SyslogOptions _options;
    private readonly ILogger<SyslogAuditSink> _logger;

    // Lazy-initialized network clients; recreated on failure.
    private UdpClient? _udpClient;
    private TcpClient? _tcpClient;

    /// <summary>
    /// Initializes a new instance of <see cref="SyslogAuditSink"/>.
    /// </summary>
    public SyslogAuditSink(
        IOptions<SyslogOptions> options,
        ILogger<SyslogAuditSink> logger)
    {
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task WriteAsync(DomainEvent auditEvent, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(_options.Endpoint))
            return; // Syslog forwarding disabled.

        string message = FormatRfc5424(auditEvent);
        byte[] payload = Encoding.UTF8.GetBytes(message);

        // Fire-and-forget with error swallowing.
        try
        {
            if (string.Equals(_options.Protocol, "tcp", StringComparison.OrdinalIgnoreCase))
                await SendTcpAsync(payload, ct);
            else
                await SendUdpAsync(payload);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex,
                "Failed to forward audit event {EventType} ({EventId}) to syslog endpoint {Endpoint}",
                auditEvent.EventType, auditEvent.Id, _options.Endpoint);

            // Reset clients so a reconnect is attempted next time.
            DisposeClients();
        }
    }

    /// <summary>
    /// Formats a <see cref="DomainEvent"/> as an RFC 5424 syslog message.
    /// </summary>
    /// <remarks>
    /// Format: <c>&lt;priority&gt;VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG</c>
    /// </remarks>
    public string FormatRfc5424(DomainEvent domainEvent)
    {
        int facility = MapFacility(_options.Facility);
        int severity = MapSeverity(domainEvent.EventType);
        int priority = (facility * 8) + severity;

        string timestamp = domainEvent.Timestamp.ToString("yyyy-MM-ddTHH:mm:ss.fffzzz");
        string hostname = Environment.MachineName;
        string appName = SanitizeHeaderField(_options.AppName, 48);
        string procId = Environment.ProcessId.ToString();
        string msgId = SanitizeHeaderField(domainEvent.EventType.ToString(), 32);

        // RFC 5424 structured data element: [gatekeeper@32473 ...]
        string structuredData = BuildStructuredData(domainEvent);

        // UTF-8 BOM prefix required by RFC 5424 §6.4 when MSG is UTF-8.
        string msg = $"\uFEFF{domainEvent.EventType} id={domainEvent.Id}";

        return $"<{priority}>1 {timestamp} {hostname} {appName} {procId} {msgId} {structuredData} {msg}";
    }

    // ── Private helpers ──────────────────────────────────────────────

    private string BuildStructuredData(DomainEvent domainEvent)
    {
        var sb = new StringBuilder();
        sb.Append("[gatekeeper@32473");

        AppendSdParam(sb, "eventId", domainEvent.Id.ToString());

        if (!string.IsNullOrWhiteSpace(domainEvent.CorrelationId))
            AppendSdParam(sb, "correlationId", domainEvent.CorrelationId);

        if (domainEvent.TenantId.HasValue)
            AppendSdParam(sb, "tenantId", domainEvent.TenantId.Value.ToString());

        AppendSdParam(sb, "actorType", domainEvent.ActorType.ToString());

        if (!string.IsNullOrWhiteSpace(domainEvent.ActorId))
            AppendSdParam(sb, "actorId", domainEvent.ActorId);

        if (!string.IsNullOrWhiteSpace(domainEvent.TargetType))
            AppendSdParam(sb, "targetType", domainEvent.TargetType);

        if (!string.IsNullOrWhiteSpace(domainEvent.TargetId))
            AppendSdParam(sb, "targetId", domainEvent.TargetId);

        if (domainEvent.Data is not null)
        {
            if (domainEvent.Data.TryGetValue("IpAddress", out object? ip) && ip is not null)
                AppendSdParam(sb, "ipAddress", ip.ToString()!);
            if (domainEvent.Data.TryGetValue("UserAgent", out object? ua) && ua is not null)
                AppendSdParam(sb, "userAgent", ua.ToString()!);
        }

        sb.Append(']');
        return sb.ToString();
    }

    private static void AppendSdParam(StringBuilder sb, string name, string value)
    {
        // RFC 5424 §6.3.3: param-value must escape '\', '"', and ']'.
        string escaped = value
            .Replace("\\", "\\\\")
            .Replace("\"", "\\\"")
            .Replace("]", "\\]");

        sb.Append($" {name}=\"{escaped}\"");
    }

    private async Task SendUdpAsync(byte[] payload)
    {
        (string host, int port) = ParseEndpoint(_options.Endpoint!);

        _udpClient ??= new UdpClient();
        await _udpClient.SendAsync(payload, payload.Length, host, port);
    }

    private async Task SendTcpAsync(byte[] payload, CancellationToken ct)
    {
        (string host, int port) = ParseEndpoint(_options.Endpoint!);

        if (_tcpClient is null || !_tcpClient.Connected)
        {
            _tcpClient?.Dispose();
            _tcpClient = new TcpClient();
            await _tcpClient.ConnectAsync(host, port, ct);
        }

        // RFC 6587 §3.4.1 octet-counting framing: "<LENGTH> <MESSAGE>"
        byte[] lengthPrefix = Encoding.UTF8.GetBytes($"{payload.Length} ");
        NetworkStream stream = _tcpClient.GetStream();
        await stream.WriteAsync(lengthPrefix, ct);
        await stream.WriteAsync(payload, ct);
        await stream.FlushAsync(ct);
    }

    private static (string Host, int Port) ParseEndpoint(string endpoint)
    {
        int lastColon = endpoint.LastIndexOf(':');
        if (lastColon < 0 || !int.TryParse(endpoint[(lastColon + 1)..], out int port))
            return (endpoint, 514); // default syslog port

        string host = endpoint[..lastColon];
        return (host, port);
    }

    /// <summary>Maps syslog facility name to numeric code per RFC 5424 §6.2.1.</summary>
    private static int MapFacility(string facility) => facility.ToLowerInvariant() switch
    {
        "kern" => 0,
        "user" => 1,
        "mail" => 2,
        "daemon" => 3,
        "auth" => 4,
        "syslog" => 5,
        "lpr" => 6,
        "news" => 7,
        "uucp" => 8,
        "cron" => 9,
        "local0" => 16,
        "local1" => 17,
        "local2" => 18,
        "local3" => 19,
        "local4" => 20,
        "local5" => 21,
        "local6" => 22,
        "local7" => 23,
        _ => 16 // default: local0
    };

    /// <summary>Maps event type to RFC 5424 severity (0=Emergency … 7=Debug).</summary>
    private static int MapSeverity(EventType eventType) => eventType switch
    {
        EventType.RefreshTokenReused => 2,              // Critical
        EventType.UserAccountLocked => 4,               // Warning
        EventType.UserLoginFailed => 4,                 // Warning
        EventType.MfaChallengeFailed => 4,              // Warning
        EventType.WebAuthnRegistrationFailed => 4,      // Warning
        EventType.WebAuthnAuthenticationFailed => 4,    // Warning
        EventType.DPoPProofRejected => 4,               // Warning
        EventType.DeviceFingerprintMismatchDetected => 3, // Error
        EventType.UserLoginSucceeded => 6,              // Informational
        EventType.TokenIssued => 7,                     // Debug
        EventType.TokenRevoked => 5,                    // Notice
        EventType.AdminActionPerformed => 5,            // Notice
        EventType.ConfigurationChanged => 5,            // Notice
        EventType.ClientSecretRotated => 5,             // Notice
        EventType.ImpersonationStarted => 4,            // Warning
        EventType.ImpersonationRevoked => 4,            // Warning
        _ => 6                                          // Default: Informational
    };

    /// <summary>
    /// Sanitizes a string for use in the RFC 5424 HEADER portion.
    /// Non-printable ASCII and SP are replaced with '_'. Result is capped at <paramref name="maxLen"/>.
    /// </summary>
    private static string SanitizeHeaderField(string? value, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(value))
            return "-";

        char[] chars = value.Take(maxLen).Select(c =>
            c >= 33 && c <= 126 ? c : '_').ToArray();

        return new string(chars);
    }

    private void DisposeClients()
    {
        _udpClient?.Dispose();
        _udpClient = null;
        _tcpClient?.Dispose();
        _tcpClient = null;
    }

    /// <inheritdoc />
    public void Dispose() => DisposeClients();
}
