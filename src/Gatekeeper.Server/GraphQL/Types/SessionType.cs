using Gatekeeper.Core.Models;
using HotChocolate.Types;

namespace Gatekeeper.Server.GraphQL.Types;

/// <summary>GraphQL type for user sessions.</summary>
public sealed class SessionType : ObjectType<Session>
{
    protected override void Configure(IObjectTypeDescriptor<Session> descriptor)
    {
        descriptor.Description("An active user session.");

        // Hide sensitive fields
        descriptor.Field(s => s.SessionToken).Ignore();
        descriptor.Field(s => s.User).Ignore();
    }
}
