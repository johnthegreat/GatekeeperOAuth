using Gatekeeper.Core.Models;
using Gatekeeper.Server.GraphQL.DataLoaders;
using HotChocolate.Types;

namespace Gatekeeper.Server.GraphQL.Types;

/// <summary>GraphQL type for OAuth 2.0 client applications.</summary>
public sealed class ClientType : ObjectType<Client>
{
    protected override void Configure(IObjectTypeDescriptor<Client> descriptor)
    {
        descriptor.Description("An OAuth 2.0 client application.");

        // Hide sensitive and internal fields
        descriptor.Field(c => c.Secrets).Ignore();
        descriptor.Field(c => c.RegistrationAccessTokenHash).Ignore();
        descriptor.Field(c => c.Jwks).Ignore();
        descriptor.Field(c => c.Tenant).Ignore();
        descriptor.Field(c => c.Branding).Ignore();

        // Resolve scopes via DataLoader to prevent N+1
        descriptor.Field("scopes")
            .Type<ListType<ObjectType<Scope>>>()
            .ResolveWith<ClientResolvers>(r => r.GetScopesAsync(default!, default!, default!));
    }

    private sealed class ClientResolvers
    {
        public async Task<IReadOnlyList<Scope>> GetScopesAsync(
            [Parent] Client client,
            ScopesByClientIdDataLoader dataLoader,
            CancellationToken ct)
            => await dataLoader.LoadAsync(client.Id, ct) ?? [];
    }
}
