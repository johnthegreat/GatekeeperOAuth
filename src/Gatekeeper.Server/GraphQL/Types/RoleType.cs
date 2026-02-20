using Gatekeeper.Core.Models;
using Gatekeeper.Server.GraphQL.DataLoaders;
using HotChocolate.Types;

namespace Gatekeeper.Server.GraphQL.Types;

/// <summary>GraphQL type for RBAC roles.</summary>
public sealed class RoleType : ObjectType<Role>
{
    protected override void Configure(IObjectTypeDescriptor<Role> descriptor)
    {
        descriptor.Description("An RBAC role with associated permissions.");

        descriptor.Field(r => r.Tenant).Ignore();

        // Expose permissions as string list via DataLoader
        descriptor.Field("permissions")
            .Type<ListType<StringType>>()
            .ResolveWith<RoleResolvers>(r => r.GetPermissionsAsync(default!, default!, default!));
    }

    private sealed class RoleResolvers
    {
        public async Task<IReadOnlyList<string>> GetPermissionsAsync(
            [Parent] Role role,
            PermissionsByRoleIdDataLoader dataLoader,
            CancellationToken ct)
        {
            var permissions = await dataLoader.LoadAsync(role.Id, ct);
            return permissions ?? [];
        }
    }
}
