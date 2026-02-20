using Gatekeeper.Core.Events;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Routes audit events to a destination (database, file, external service).
/// </summary>
public interface IAuditSink
{
    /// <summary>
    /// Persists an audit event.
    /// </summary>
    Task WriteAsync(DomainEvent auditEvent, CancellationToken ct);
}
