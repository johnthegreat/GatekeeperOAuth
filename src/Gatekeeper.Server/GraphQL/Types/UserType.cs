using Gatekeeper.Core.Models;
using Gatekeeper.Server.GraphQL.DataLoaders;
using HotChocolate.Types;

namespace Gatekeeper.Server.GraphQL.Types;

/// <summary>GraphQL type for user accounts.</summary>
public sealed class UserType : ObjectType<User>
{
    protected override void Configure(IObjectTypeDescriptor<User> descriptor)
    {
        descriptor.Description("A user account.");

        // Hide sensitive and internal fields
        descriptor.Field(u => u.Credentials).Ignore();
        descriptor.Field(u => u.PasswordHistories).Ignore();
        descriptor.Field(u => u.MfaRememberDevices).Ignore();
        descriptor.Field(u => u.WebAuthnCredentials).Ignore();
        descriptor.Field(u => u.Sessions).Ignore();
        descriptor.Field(u => u.Consents).Ignore();
        descriptor.Field(u => u.ExternalIds).Ignore();
        descriptor.Field(u => u.TermsAcceptances).Ignore();
        descriptor.Field(u => u.Tenant).Ignore();
        descriptor.Field(u => u.Metadata).Ignore();

        // Resolve roles via DataLoader to prevent N+1
        descriptor.Field("roles")
            .Type<ListType<ObjectType<Role>>>()
            .ResolveWith<UserResolvers>(r => r.GetRolesAsync(default!, default!, default!));
    }

    private sealed class UserResolvers
    {
        public async Task<IReadOnlyList<Role>> GetRolesAsync(
            [Parent] User user,
            RolesByUserIdDataLoader dataLoader,
            CancellationToken ct)
            => await dataLoader.LoadAsync(user.Id, ct) ?? [];
    }
}
