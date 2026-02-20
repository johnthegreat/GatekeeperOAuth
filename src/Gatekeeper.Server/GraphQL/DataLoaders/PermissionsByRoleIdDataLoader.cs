using Gatekeeper.Core.Interfaces;
using GreenDonut;

namespace Gatekeeper.Server.GraphQL.DataLoaders;

/// <summary>Batches permission lookups by role ID to prevent N+1 queries.</summary>
public sealed class PermissionsByRoleIdDataLoader : GroupedDataLoader<Guid, string>
{
    private readonly IServiceProvider _serviceProvider;

    public PermissionsByRoleIdDataLoader(
        IServiceProvider serviceProvider,
        IBatchScheduler batchScheduler,
        DataLoaderOptions? options = null)
        : base(batchScheduler, options)
    {
        _serviceProvider = serviceProvider;
    }

    protected override async Task<ILookup<Guid, string>> LoadGroupedBatchAsync(
        IReadOnlyList<Guid> keys,
        CancellationToken ct)
    {
        using var scope = _serviceProvider.CreateScope();
        var roleService = scope.ServiceProvider.GetRequiredService<IRoleService>();

        var results = new List<(Guid RoleId, string Permission)>();
        foreach (var roleId in keys)
        {
            var permissions = await roleService.ListPermissionsAsync(roleId, ct);
            foreach (var p in permissions)
                results.Add((roleId, p.Permission));
        }

        return results.ToLookup(x => x.RoleId, x => x.Permission);
    }
}
