using Gatekeeper.Server.GraphQL.DataLoaders;
using Gatekeeper.Server.GraphQL.Errors;
using Gatekeeper.Server.GraphQL.Types;
using Gatekeeper.Server.Configuration;

namespace Gatekeeper.Server.GraphQL;

/// <summary>
/// Registers HotChocolate GraphQL services and type system.
/// </summary>
public static class GraphQLServiceExtensions
{
    public static IServiceCollection AddGatekeeperGraphQL(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        services.Configure<GraphQLOptions>(
            configuration.GetSection("GATEKEEPER:GraphQL"));

        services
            .AddGraphQLServer()
            .AddQueryType<GatekeeperQuery>()
            .AddMutationType<GatekeeperMutation>()
            .AddSubscriptionType<GatekeeperSubscription>()
            .AddType<ClientType>()
            .AddType<UserType>()
            .AddType<RoleType>()
            .AddType<ScopeType>()
            .AddType<GroupType>()
            .AddType<SessionType>()
            .AddType<AuditEventType>()
            .AddDataLoader<RolesByUserIdDataLoader>()
            .AddDataLoader<ScopesByClientIdDataLoader>()
            .AddDataLoader<PermissionsByRoleIdDataLoader>()
            .AddDataLoader<MembersByGroupIdDataLoader>()
            .BindRuntimeType<uint, HotChocolate.Types.IntType>()
            .AddFiltering(c => c.AddDefaults().BindRuntimeType<uint, HotChocolate.Data.Filters.ComparableOperationFilterInputType<uint>>())
            .AddSorting()
            .AddErrorFilter<GraphQLErrorFilter>()
            .AddInMemorySubscriptions()
            .AddMaxExecutionDepthRule(10)
            .ModifyRequestOptions(opt =>
            {
                opt.IncludeExceptionDetails = false;
            });

        return services;
    }
}
