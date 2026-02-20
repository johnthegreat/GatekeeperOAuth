using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using GreenDonut;

namespace Gatekeeper.Server.GraphQL.DataLoaders;

/// <summary>Batches role lookups by user ID to prevent N+1 queries.</summary>
public sealed class RolesByUserIdDataLoader : GroupedDataLoader<Guid, Role>
{
    private readonly IServiceProvider _serviceProvider;

    public RolesByUserIdDataLoader(
        IServiceProvider serviceProvider,
        IBatchScheduler batchScheduler,
        DataLoaderOptions? options = null)
        : base(batchScheduler, options)
    {
        _serviceProvider = serviceProvider;
    }

    protected override async Task<ILookup<Guid, Role>> LoadGroupedBatchAsync(
        IReadOnlyList<Guid> keys,
        CancellationToken ct)
    {
        using var scope = _serviceProvider.CreateScope();
        var roleService = scope.ServiceProvider.GetRequiredService<IRoleService>();

        var results = new List<(Guid UserId, Role Role)>();
        foreach (var userId in keys)
        {
            var userRoles = await roleService.ListUserRolesAsync(userId, ct);
            foreach (var ur in userRoles)
            {
                var role = await roleService.FindByIdAsync(ur.RoleId, ct);
                if (role is not null)
                    results.Add((userId, role));
            }
        }

        return results.ToLookup(x => x.UserId, x => x.Role);
    }
}
