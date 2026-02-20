using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Append-only audit event record. No UPDATE or DELETE.
/// </summary>
public sealed class AuditEvent
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant context (null for global events).</summary>
    public Guid? TenantId { get; set; }

    /// <summary>Type of event.</summary>
    public EventType EventType { get; set; }

    /// <summary>Who performed the action.</summary>
    public ActorType ActorType { get; set; }

    /// <summary>Identifier of the actor (user ID, client ID, "system").</summary>
    public string? ActorId { get; set; }

    /// <summary>Type of the target entity (e.g. "User", "Client").</summary>
    public string? TargetType { get; set; }

    /// <summary>Identifier of the target entity.</summary>
    public string? TargetId { get; set; }

    /// <summary>IP address of the request.</summary>
    public string? IpAddress { get; set; }

    /// <summary>User-Agent header value.</summary>
    public string? UserAgent { get; set; }

    /// <summary>Correlation ID for request tracing.</summary>
    public string? CorrelationId { get; set; }

    /// <summary>JSON blob with event-specific details.</summary>
    public string? Details { get; set; }

    /// <summary>Timestamp when the event occurred.</summary>
    public DateTimeOffset CreatedAt { get; set; }
}
