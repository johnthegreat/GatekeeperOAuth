using Gatekeeper.Core.Models;
using HotChocolate;
using HotChocolate.Execution;
using HotChocolate.Subscriptions;
using HotChocolate.Types;

namespace Gatekeeper.Server.GraphQL;

/// <summary>Root subscription type for real-time GraphQL events.</summary>
public sealed class GatekeeperSubscription
{
    /// <summary>Subscribe to new audit events as they occur.</summary>
    [Subscribe]
    [Topic(nameof(OnAuditEvent))]
    public AuditEvent OnAuditEvent([EventMessage] AuditEvent auditEvent)
        => auditEvent;

    /// <summary>Subscribe to new session creation/revocation events.</summary>
    [Subscribe]
    [Topic(nameof(OnSessionChanged))]
    public Session OnSessionChanged([EventMessage] Session session)
        => session;
}
