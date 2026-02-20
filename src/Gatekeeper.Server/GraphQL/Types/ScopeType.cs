using Gatekeeper.Core.Models;
using HotChocolate.Types;

namespace Gatekeeper.Server.GraphQL.Types;

/// <summary>GraphQL type for OAuth 2.0 scopes.</summary>
public sealed class ScopeType : ObjectType<Scope>
{
    protected override void Configure(IObjectTypeDescriptor<Scope> descriptor)
    {
        descriptor.Description("An OAuth 2.0 scope defining access boundaries.");

        descriptor.Field(s => s.Tenant).Ignore();
    }
}
