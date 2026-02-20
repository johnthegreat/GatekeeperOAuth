using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using GreenDonut;

namespace Gatekeeper.Server.GraphQL.DataLoaders;

/// <summary>Batches member lookups by group ID to prevent N+1 queries.</summary>
public sealed class MembersByGroupIdDataLoader : GroupedDataLoader<Guid, User>
{
    private readonly IServiceProvider _serviceProvider;

    public MembersByGroupIdDataLoader(
        IServiceProvider serviceProvider,
        IBatchScheduler batchScheduler,
        DataLoaderOptions? options = null)
        : base(batchScheduler, options)
    {
        _serviceProvider = serviceProvider;
    }

    protected override async Task<ILookup<Guid, User>> LoadGroupedBatchAsync(
        IReadOnlyList<Guid> keys,
        CancellationToken ct)
    {
        using var scope = _serviceProvider.CreateScope();
        var groupService = scope.ServiceProvider.GetRequiredService<IGroupService>();
        var userService = scope.ServiceProvider.GetRequiredService<IUserService>();

        var results = new List<(Guid GroupId, User User)>();
        foreach (var groupId in keys)
        {
            var members = await groupService.ListMembersAsync(groupId, 0, 10000, ct);
            foreach (var m in members)
            {
                var user = await userService.FindByIdAsync(m.UserId, ct);
                if (user is not null)
                    results.Add((groupId, user));
            }
        }

        return results.ToLookup(x => x.GroupId, x => x.User);
    }
}
