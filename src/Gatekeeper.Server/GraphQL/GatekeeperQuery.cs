using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using HotChocolate;
using HotChocolate.Data;
using HotChocolate.Types;
using HotChocolate.Types.Pagination;

namespace Gatekeeper.Server.GraphQL;

/// <summary>Root query type for the Gatekeeper GraphQL API.</summary>
public sealed class GatekeeperQuery
{
    /// <summary>List all clients in the current tenant with cursor-based pagination.</summary>
    [UsePaging(MaxPageSize = 100, DefaultPageSize = 25, IncludeTotalCount = true)]
    [UseFiltering]
    [UseSorting]
    public async Task<IEnumerable<Client>> GetClients(
        [Service] IClientService clientService,
        [Service] ITenantProvider tenantProvider,
        CancellationToken ct)
    {
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        return await clientService.ListAsync(tenantId, 0, 10000, ct);
    }

    /// <summary>Get a single client by ID.</summary>
    public async Task<Client?> GetClientById(
        Guid id,
        [Service] IClientService clientService,
        CancellationToken ct)
        => await clientService.FindByIdAsync(id, ct);

    /// <summary>List all users in the current tenant.</summary>
    [UsePaging(MaxPageSize = 100, DefaultPageSize = 25, IncludeTotalCount = true)]
    [UseFiltering]
    [UseSorting]
    public async Task<IEnumerable<User>> GetUsers(
        [Service] IUserService userService,
        [Service] ITenantProvider tenantProvider,
        CancellationToken ct)
    {
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        return await userService.ListAsync(tenantId, 0, 10000, ct);
    }

    /// <summary>Get a single user by ID.</summary>
    public async Task<User?> GetUserById(
        Guid id,
        [Service] IUserService userService,
        CancellationToken ct)
        => await userService.FindByIdAsync(id, ct);

    /// <summary>Find a user by username.</summary>
    public async Task<User?> GetUserByUsername(
        string username,
        [Service] IUserService userService,
        CancellationToken ct)
        => await userService.FindByUsernameAsync(username, ct);

    /// <summary>List all roles in the current tenant.</summary>
    [UsePaging(MaxPageSize = 100, DefaultPageSize = 25, IncludeTotalCount = true)]
    [UseFiltering]
    [UseSorting]
    public async Task<IEnumerable<Role>> GetRoles(
        [Service] IRoleService roleService,
        [Service] ITenantProvider tenantProvider,
        CancellationToken ct)
    {
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        return await roleService.ListAsync(tenantId, 0, 10000, ct);
    }

    /// <summary>Get a single role by ID.</summary>
    public async Task<Role?> GetRoleById(
        Guid id,
        [Service] IRoleService roleService,
        CancellationToken ct)
        => await roleService.FindByIdAsync(id, ct);

    /// <summary>List all scopes in the current tenant.</summary>
    [UsePaging(MaxPageSize = 100, DefaultPageSize = 25, IncludeTotalCount = true)]
    [UseFiltering]
    [UseSorting]
    public async Task<IEnumerable<Scope>> GetScopes(
        [Service] IScopeService scopeService,
        [Service] ITenantProvider tenantProvider,
        CancellationToken ct)
    {
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        return await scopeService.ListAsync(tenantId, ct);
    }

    /// <summary>List all groups in the current tenant.</summary>
    [UsePaging(MaxPageSize = 100, DefaultPageSize = 25, IncludeTotalCount = true)]
    [UseFiltering]
    [UseSorting]
    public async Task<IEnumerable<Group>> GetGroups(
        [Service] IGroupService groupService,
        [Service] ITenantProvider tenantProvider,
        CancellationToken ct)
    {
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        return await groupService.ListAsync(tenantId, 0, 10000, ct);
    }

    /// <summary>List sessions for a specific user.</summary>
    [UsePaging(MaxPageSize = 50, DefaultPageSize = 25, IncludeTotalCount = true)]
    public async Task<IEnumerable<Session>> GetUserSessions(
        Guid userId,
        [Service] ISessionManagementService sessionService,
        CancellationToken ct)
        => await sessionService.ListUserSessionsAsync(userId, ct);
}
