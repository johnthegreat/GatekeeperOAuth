using Gatekeeper.Core.Models;
using Gatekeeper.Server.GraphQL.DataLoaders;
using HotChocolate.Types;

namespace Gatekeeper.Server.GraphQL.Types;

/// <summary>GraphQL type for user groups.</summary>
public sealed class GroupType : ObjectType<Group>
{
    protected override void Configure(IObjectTypeDescriptor<Group> descriptor)
    {
        descriptor.Description("A user group for organizational membership.");

        descriptor.Field(g => g.Tenant).Ignore();
        descriptor.Field(g => g.Members).Ignore();

        // Resolve members via DataLoader
        descriptor.Field("members")
            .Type<ListType<ObjectType<User>>>()
            .ResolveWith<GroupResolvers>(r => r.GetMembersAsync(default!, default!, default!));
    }

    private sealed class GroupResolvers
    {
        public async Task<IReadOnlyList<User>> GetMembersAsync(
            [Parent] Group group,
            MembersByGroupIdDataLoader dataLoader,
            CancellationToken ct)
            => await dataLoader.LoadAsync(group.Id, ct) ?? [];
    }
}
