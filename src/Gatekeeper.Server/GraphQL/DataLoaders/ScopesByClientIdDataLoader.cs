using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using GreenDonut;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.GraphQL.DataLoaders;

/// <summary>Batches scope lookups by client ID to prevent N+1 queries.</summary>
public sealed class ScopesByClientIdDataLoader : GroupedDataLoader<Guid, Scope>
{
    private readonly IServiceProvider _serviceProvider;

    public ScopesByClientIdDataLoader(
        IServiceProvider serviceProvider,
        IBatchScheduler batchScheduler,
        DataLoaderOptions? options = null)
        : base(batchScheduler, options)
    {
        _serviceProvider = serviceProvider;
    }

    protected override async Task<ILookup<Guid, Scope>> LoadGroupedBatchAsync(
        IReadOnlyList<Guid> keys,
        CancellationToken ct)
    {
        using var scope = _serviceProvider.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<GatekeeperDbContext>();

        var clientScopes = await db.Set<ClientScope>()
            .Where(cs => keys.Contains(cs.ClientId))
            .Include(cs => cs.Scope)
            .ToListAsync(ct);

        return clientScopes.ToLookup(cs => cs.ClientId, cs => cs.Scope);
    }
}
