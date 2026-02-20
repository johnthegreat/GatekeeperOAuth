namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// SIEM-compatible representation of a domain/audit event.
/// Provides all mandatory fields required by common SIEM platforms including
/// Splunk, Elastic SIEM, Microsoft Sentinel, and IBM QRadar.
/// </summary>
/// <param name="CorrelationId">Unique correlation ID for request tracing across systems.</param>
/// <param name="TenantId">Tenant context; <c>null</c> for global/system events.</param>
/// <param name="ActorType">Type of actor that performed the action (User, Client, System, Admin).</param>
/// <param name="ActorId">Identifier of the actor (user ID, client ID, or "system").</param>
/// <param name="TargetType">Type of the target entity (e.g. "User", "Client", "Session").</param>
/// <param name="TargetId">Identifier of the target entity.</param>
/// <param name="EventType">String name of the event type (e.g. "UserLoginSucceeded").</param>
/// <param name="IpAddress">Source IP address of the request, if available.</param>
/// <param name="UserAgent">HTTP User-Agent header value, if available.</param>
/// <param name="Timestamp">ISO 8601 timestamp when the event occurred.</param>
/// <param name="Severity">Severity level string (e.g. "info", "warn", "critical").</param>
/// <param name="Details">Additional event-specific data as a key/value dictionary.</param>
public sealed record SiemEvent(
    string? CorrelationId,
    string? TenantId,
    string ActorType,
    string? ActorId,
    string? TargetType,
    string? TargetId,
    string EventType,
    string? IpAddress,
    string? UserAgent,
    string Timestamp,
    string Severity,
    IDictionary<string, object>? Details
);
