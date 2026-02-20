using Gatekeeper.Core.Models;
using HotChocolate.Types;

namespace Gatekeeper.Server.GraphQL.Types;

/// <summary>GraphQL type for audit log events.</summary>
public sealed class AuditEventType : ObjectType<AuditEvent>
{
    protected override void Configure(IObjectTypeDescriptor<AuditEvent> descriptor)
    {
        descriptor.Description("An audit log event recording a significant action.");

        // EventType is an enum — HC handles it automatically
        descriptor.Field(a => a.EventType).Type<NonNullType<StringType>>();
    }
}
