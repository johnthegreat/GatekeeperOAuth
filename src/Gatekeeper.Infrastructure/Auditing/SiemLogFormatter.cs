using System.Text;
using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Auditing;

/// <summary>
/// Converts <see cref="DomainEvent"/> instances to SIEM-compatible formats.
/// Supports JSON (all SIEM platforms) and CEF (Common Event Format for ArcSight, QRadar, Splunk).
/// </summary>
public sealed class SiemLogFormatter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = false
    };

    /// <summary>
    /// Converts a <see cref="DomainEvent"/> to a <see cref="SiemEvent"/> record containing
    /// all mandatory SIEM fields in a strongly-typed form.
    /// </summary>
    /// <param name="domainEvent">The domain event to convert.</param>
    /// <returns>A populated <see cref="SiemEvent"/> record.</returns>
    public SiemEvent ToSiemEvent(DomainEvent domainEvent)
    {
        string? ipAddress = null;
        string? userAgent = null;

        if (domainEvent.Data is not null)
        {
            if (domainEvent.Data.TryGetValue("IpAddress", out object? ip))
                ipAddress = ip?.ToString();
            if (domainEvent.Data.TryGetValue("UserAgent", out object? ua))
                userAgent = ua?.ToString();
        }

        return new SiemEvent(
            CorrelationId: domainEvent.CorrelationId,
            TenantId: domainEvent.TenantId?.ToString(),
            ActorType: domainEvent.ActorType.ToString(),
            ActorId: domainEvent.ActorId,
            TargetType: domainEvent.TargetType,
            TargetId: domainEvent.TargetId,
            EventType: domainEvent.EventType.ToString(),
            IpAddress: ipAddress,
            UserAgent: userAgent,
            Timestamp: domainEvent.Timestamp.ToString("yyyy-MM-ddTHH:mm:ss.fffzzz"),
            Severity: MapSeverityLabel(domainEvent.EventType),
            Details: domainEvent.Data
        );
    }

    /// <summary>
    /// Serializes a <see cref="DomainEvent"/> as a SIEM-compatible JSON string.
    /// All mandatory SIEM fields are always present (null fields serialize as JSON null).
    /// </summary>
    /// <param name="domainEvent">The domain event to format.</param>
    /// <returns>A JSON string suitable for ingestion by Splunk HEC, Elastic, or Sentinel.</returns>
    public string FormatAsJson(DomainEvent domainEvent)
    {
        SiemEvent siemEvent = ToSiemEvent(domainEvent);
        return JsonSerializer.Serialize(siemEvent, JsonOptions);
    }

    /// <summary>
    /// Formats a <see cref="DomainEvent"/> as a CEF (Common Event Format) string.
    /// CEF is the standard format used by ArcSight, IBM QRadar, and compatible SIEMs.
    /// </summary>
    /// <remarks>
    /// CEF format: <c>CEF:Version|Device Vendor|Device Product|Device Version|Device Event Class ID|Name|Severity|Extension</c>
    /// </remarks>
    /// <param name="domainEvent">The domain event to format.</param>
    /// <returns>A CEF-formatted string.</returns>
    public string FormatAsCef(DomainEvent domainEvent)
    {
        string eventType = domainEvent.EventType.ToString();
        int severity = MapCefSeverity(domainEvent.EventType);

        // CEF header fields: pipe characters inside must be escaped.
        string vendor = EscapeCefHeader("Gatekeeper");
        string product = EscapeCefHeader("OAuth-OIDC-Server");
        string version = EscapeCefHeader("1.0");
        string eventClassId = EscapeCefHeader(eventType);
        string name = EscapeCefHeader(FormatEventName(domainEvent.EventType));

        // CEF extension — key=value pairs, values escape '\\', '\n', '='
        var ext = new StringBuilder();

        AppendCefExtension(ext, "rt", domainEvent.Timestamp.ToUniversalTime().ToUnixTimeMilliseconds().ToString());
        AppendCefExtension(ext, "msg", eventType);

        if (!string.IsNullOrWhiteSpace(domainEvent.CorrelationId))
            AppendCefExtension(ext, "externalId", domainEvent.CorrelationId);

        if (domainEvent.TenantId.HasValue)
            AppendCefExtension(ext, "cs1", domainEvent.TenantId.Value.ToString(), "tenantId");

        AppendCefExtension(ext, "cs2", domainEvent.ActorType.ToString(), "actorType");

        if (!string.IsNullOrWhiteSpace(domainEvent.ActorId))
            AppendCefExtension(ext, "suid", domainEvent.ActorId);

        if (!string.IsNullOrWhiteSpace(domainEvent.TargetType))
            AppendCefExtension(ext, "cs3", domainEvent.TargetType, "targetType");

        if (!string.IsNullOrWhiteSpace(domainEvent.TargetId))
            AppendCefExtension(ext, "cs4", domainEvent.TargetId, "targetId");

        if (domainEvent.Data is not null)
        {
            if (domainEvent.Data.TryGetValue("IpAddress", out object? ip) && ip is not null)
                AppendCefExtension(ext, "src", ip.ToString()!);

            if (domainEvent.Data.TryGetValue("UserAgent", out object? ua) && ua is not null)
                AppendCefExtension(ext, "requestClientApplication", ua.ToString()!);
        }

        string extensions = ext.Length > 0 ? ext.ToString().TrimEnd() : "";

        return $"CEF:0|{vendor}|{product}|{version}|{eventClassId}|{name}|{severity}|{extensions}";
    }

    // ── Private helpers ──────────────────────────────────────────────

    private static string MapSeverityLabel(EventType eventType) => eventType switch
    {
        EventType.RefreshTokenReused => "critical",
        EventType.DeviceFingerprintMismatchDetected => "error",
        EventType.UserAccountLocked => "warning",
        EventType.UserLoginFailed => "warning",
        EventType.MfaChallengeFailed => "warning",
        EventType.WebAuthnRegistrationFailed => "warning",
        EventType.WebAuthnAuthenticationFailed => "warning",
        EventType.DPoPProofRejected => "warning",
        EventType.ImpersonationStarted => "warning",
        EventType.ImpersonationRevoked => "warning",
        EventType.MagicLinkVerificationFailed => "warning",
        EventType.EmailOtpVerificationFailed => "warning",
        EventType.SmsOtpVerificationFailed => "warning",
        EventType.JwtBearerGrantFailed => "warning",
        EventType.TokenRevoked => "notice",
        EventType.AdminActionPerformed => "notice",
        EventType.ConfigurationChanged => "notice",
        EventType.ClientSecretRotated => "notice",
        EventType.TokenIssued => "debug",
        EventType.TokenIntrospected => "debug",
        EventType.RequestProcessed => "debug",
        _ => "info"
    };

    /// <summary>Maps EventType to CEF severity 0–10 (0=Unknown, 10=Very-High).</summary>
    private static int MapCefSeverity(EventType eventType) => eventType switch
    {
        EventType.RefreshTokenReused => 10,
        EventType.DeviceFingerprintMismatchDetected => 8,
        EventType.UserAccountLocked => 7,
        EventType.UserLoginFailed => 6,
        EventType.MfaChallengeFailed => 6,
        EventType.WebAuthnAuthenticationFailed => 6,
        EventType.DPoPProofRejected => 6,
        EventType.ImpersonationStarted => 6,
        EventType.ImpersonationRevoked => 7,
        EventType.JwtBearerGrantFailed => 6,
        EventType.TokenRevoked => 4,
        EventType.AdminActionPerformed => 4,
        EventType.ConfigurationChanged => 5,
        EventType.ClientSecretRotated => 5,
        EventType.TokenIssued => 2,
        EventType.RequestProcessed => 1,
        _ => 3
    };

    /// <summary>Converts EventType enum name to a human-readable display name.</summary>
    private static string FormatEventName(EventType eventType)
    {
        // Insert spaces before each capital letter (PascalCase → Title Case).
        string name = eventType.ToString();
        var sb = new StringBuilder(name.Length + 8);
        for (int i = 0; i < name.Length; i++)
        {
            if (i > 0 && char.IsUpper(name[i]))
                sb.Append(' ');
            sb.Append(name[i]);
        }

        return sb.ToString();
    }

    /// <summary>
    /// Escapes a value for use in a CEF header field.
    /// Pipe characters (<c>|</c>) and backslashes must be escaped.
    /// </summary>
    private static string EscapeCefHeader(string value) =>
        value.Replace("\\", "\\\\").Replace("|", "\\|");

    /// <summary>
    /// Escapes a value for use in a CEF extension field.
    /// Equals signs, backslashes, and newlines must be escaped.
    /// </summary>
    private static string EscapeCefExtensionValue(string value) =>
        value.Replace("\\", "\\\\").Replace("=", "\\=").Replace("\n", "\\n").Replace("\r", "\\r");

    private static void AppendCefExtension(StringBuilder sb, string key, string value, string? label = null)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            sb.Append($" {key}={EscapeCefExtensionValue(value)}");
            if (label is not null)
                sb.Append($" {key}Label={EscapeCefExtensionValue(label)}");
        }
    }
}
