using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using HotChocolate;
using HotChocolate.Subscriptions;
using ClientTypeEnum = Gatekeeper.Core.Constants.ClientType;

namespace Gatekeeper.Server.GraphQL;

// ── Input types ────────────────────────────────────────────────────

public sealed record CreateClientInput(
    string ClientId,
    string ClientName,
    string ClientType,
    bool RequireClientSecret,
    bool RequirePkce,
    string? AllowedGrantTypes,
    int AccessTokenLifetimeSeconds = 3600,
    int RefreshTokenLifetimeSeconds = 86400,
    bool AllowOfflineAccess = false,
    string? Description = null,
    string? ClientUri = null,
    string TokenEndpointAuthMethod = "client_secret_basic");

public sealed record UpdateClientInput(
    Guid Id,
    string? ClientName = null,
    bool? IsActive = null,
    bool? RequirePkce = null,
    string? AllowedGrantTypes = null,
    int? AccessTokenLifetimeSeconds = null,
    int? RefreshTokenLifetimeSeconds = null,
    bool? AllowOfflineAccess = null,
    string? Description = null,
    string? ClientUri = null);

public sealed record CreateUserInput(
    string Username,
    string Email,
    string Password,
    string? DisplayName = null);

public sealed record UpdateUserInput(
    Guid Id,
    string? Email = null,
    string? DisplayName = null,
    bool? IsActive = null);

public sealed record CreateRoleInput(
    string Name,
    string? DisplayName = null,
    string? Description = null);

public sealed record AssignRoleInput(Guid UserId, Guid RoleId);

public sealed record RevokeSessionInput(Guid SessionId);

// ── Payload types ──────────────────────────────────────────────────

public sealed record ClientPayload(Client? Client, string? Error = null);
public sealed record UserPayload(User? User, string? Error = null);
public sealed record RolePayload(Role? Role, string? Error = null);
public sealed record SessionPayload(bool Success, string? Error = null);

// ── Mutation resolver ──────────────────────────────────────────────

/// <summary>Root mutation type for the Gatekeeper GraphQL API.</summary>
public sealed class GatekeeperMutation
{
    private static DomainEvent CreateEvent(EventType eventType, Guid? tenantId, string? targetType, string? targetId)
        => new(Guid.NewGuid(), eventType, tenantId, ActorType.Admin, null, targetType, targetId, DateTimeOffset.UtcNow, null, null);

    // ── Client mutations ───────────────────────────────────────────

    public async Task<ClientPayload> CreateClient(
        CreateClientInput input,
        [Service] IClientService clientService,
        [Service] ITenantProvider tenantProvider,
        [Service] IEventPublisher eventPublisher,
        [Service] ITopicEventSender eventSender,
        CancellationToken ct)
    {
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var client = new Client
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            ClientId = input.ClientId,
            ClientName = input.ClientName,
            ClientType = Enum.Parse<ClientTypeEnum>(input.ClientType, ignoreCase: true),
            RequireClientSecret = input.RequireClientSecret,
            RequirePkce = input.RequirePkce,
            AllowedGrantTypes = input.AllowedGrantTypes ?? string.Empty,
            AccessTokenLifetimeSeconds = input.AccessTokenLifetimeSeconds,
            RefreshTokenLifetimeSeconds = input.RefreshTokenLifetimeSeconds,
            AllowOfflineAccess = input.AllowOfflineAccess,
            Description = input.Description,
            ClientUri = input.ClientUri,
            TokenEndpointAuthMethod = input.TokenEndpointAuthMethod,
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        var created = await clientService.CreateAsync(client, ct);
        await eventPublisher.PublishAsync(CreateEvent(EventType.GraphQlMutationExecuted, tenantId, "Client", created.Id.ToString()), ct);
        await eventSender.SendAsync(nameof(GatekeeperSubscription.OnAuditEvent),
            new AuditEvent
            {
                Id = Guid.NewGuid(),
                TenantId = tenantId,
                EventType = EventType.GraphQlMutationExecuted,
                ActorType = ActorType.Admin,
                TargetType = "Client",
                TargetId = created.Id.ToString(),
                Details = $"Created client {created.ClientId}",
                CreatedAt = DateTimeOffset.UtcNow
            }, ct);

        return new ClientPayload(created);
    }

    public async Task<ClientPayload> UpdateClient(
        UpdateClientInput input,
        [Service] IClientService clientService,
        [Service] ITenantProvider tenantProvider,
        [Service] IEventPublisher eventPublisher,
        CancellationToken ct)
    {
        var existing = await clientService.FindByIdAsync(input.Id, ct);
        if (existing is null)
            return new ClientPayload(null, $"Client {input.Id} not found.");

        if (input.ClientName is not null) existing.ClientName = input.ClientName;
        if (input.IsActive.HasValue) existing.IsActive = input.IsActive.Value;
        if (input.RequirePkce.HasValue) existing.RequirePkce = input.RequirePkce.Value;
        if (input.AllowedGrantTypes is not null) existing.AllowedGrantTypes = input.AllowedGrantTypes;
        if (input.AccessTokenLifetimeSeconds.HasValue) existing.AccessTokenLifetimeSeconds = input.AccessTokenLifetimeSeconds.Value;
        if (input.RefreshTokenLifetimeSeconds.HasValue) existing.RefreshTokenLifetimeSeconds = input.RefreshTokenLifetimeSeconds.Value;
        if (input.AllowOfflineAccess.HasValue) existing.AllowOfflineAccess = input.AllowOfflineAccess.Value;
        if (input.Description is not null) existing.Description = input.Description;
        if (input.ClientUri is not null) existing.ClientUri = input.ClientUri;
        existing.UpdatedAt = DateTimeOffset.UtcNow;

        var updated = await clientService.UpdateAsync(existing, ct);
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        await eventPublisher.PublishAsync(CreateEvent(EventType.GraphQlMutationExecuted, tenantId, "Client", updated.Id.ToString()), ct);

        return new ClientPayload(updated);
    }

    public async Task<ClientPayload> DeleteClient(
        Guid id,
        [Service] IClientService clientService,
        [Service] ITenantProvider tenantProvider,
        [Service] IEventPublisher eventPublisher,
        CancellationToken ct)
    {
        var existing = await clientService.FindByIdAsync(id, ct);
        if (existing is null)
            return new ClientPayload(null, $"Client {id} not found.");

        await clientService.DeleteAsync(id, ct);
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        await eventPublisher.PublishAsync(CreateEvent(EventType.GraphQlMutationExecuted, tenantId, "Client", id.ToString()), ct);

        return new ClientPayload(existing);
    }

    // ── User mutations ─────────────────────────────────────────────

    public async Task<UserPayload> CreateUser(
        CreateUserInput input,
        [Service] IUserService userService,
        [Service] ITenantProvider tenantProvider,
        [Service] IEventPublisher eventPublisher,
        [Service] ITopicEventSender eventSender,
        CancellationToken ct)
    {
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var user = new User
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Username = input.Username,
            Email = input.Email,
            DisplayName = input.DisplayName,
            IsActive = true,
            Status = UserStatus.Active,
            EmailVerified = false,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        var created = await userService.CreateAsync(user, input.Password, ct);
        await eventPublisher.PublishAsync(CreateEvent(EventType.GraphQlMutationExecuted, tenantId, "User", created.Id.ToString()), ct);
        await eventSender.SendAsync(nameof(GatekeeperSubscription.OnAuditEvent),
            new AuditEvent
            {
                Id = Guid.NewGuid(),
                TenantId = tenantId,
                EventType = EventType.GraphQlMutationExecuted,
                ActorType = ActorType.Admin,
                TargetType = "User",
                TargetId = created.Id.ToString(),
                Details = $"Created user {created.Username}",
                CreatedAt = DateTimeOffset.UtcNow
            }, ct);

        return new UserPayload(created);
    }

    public async Task<UserPayload> UpdateUser(
        UpdateUserInput input,
        [Service] IUserService userService,
        [Service] ITenantProvider tenantProvider,
        [Service] IEventPublisher eventPublisher,
        CancellationToken ct)
    {
        var existing = await userService.FindByIdAsync(input.Id, ct);
        if (existing is null)
            return new UserPayload(null, $"User {input.Id} not found.");

        if (input.Email is not null) existing.Email = input.Email;
        if (input.DisplayName is not null) existing.DisplayName = input.DisplayName;
        if (input.IsActive.HasValue) existing.IsActive = input.IsActive.Value;
        existing.UpdatedAt = DateTimeOffset.UtcNow;

        var updated = await userService.UpdateAsync(existing, ct);
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        await eventPublisher.PublishAsync(CreateEvent(EventType.GraphQlMutationExecuted, tenantId, "User", updated.Id.ToString()), ct);

        return new UserPayload(updated);
    }

    public async Task<UserPayload> DeleteUser(
        Guid id,
        [Service] IUserService userService,
        [Service] ITenantProvider tenantProvider,
        [Service] IEventPublisher eventPublisher,
        CancellationToken ct)
    {
        var existing = await userService.FindByIdAsync(id, ct);
        if (existing is null)
            return new UserPayload(null, $"User {id} not found.");

        await userService.DeleteAsync(id, ct);
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        await eventPublisher.PublishAsync(CreateEvent(EventType.GraphQlMutationExecuted, tenantId, "User", id.ToString()), ct);

        return new UserPayload(existing);
    }

    // ── Role mutations ─────────────────────────────────────────────

    public async Task<RolePayload> CreateRole(
        CreateRoleInput input,
        [Service] IRoleService roleService,
        [Service] ITenantProvider tenantProvider,
        [Service] IEventPublisher eventPublisher,
        CancellationToken ct)
    {
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var role = new Role
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Name = input.Name,
            DisplayName = input.DisplayName,
            Description = input.Description,
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        var created = await roleService.CreateAsync(role, ct);
        await eventPublisher.PublishAsync(CreateEvent(EventType.GraphQlMutationExecuted, tenantId, "Role", created.Id.ToString()), ct);

        return new RolePayload(created);
    }

    public async Task<RolePayload> AssignRole(
        AssignRoleInput input,
        [Service] IRoleService roleService,
        [Service] ITenantProvider tenantProvider,
        [Service] IEventPublisher eventPublisher,
        CancellationToken ct)
    {
        await roleService.AssignToUserAsync(input.UserId, input.RoleId, ct);
        var role = await roleService.FindByIdAsync(input.RoleId, ct);
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        await eventPublisher.PublishAsync(CreateEvent(EventType.GraphQlMutationExecuted, tenantId, "UserRole", input.UserId.ToString()), ct);

        return new RolePayload(role);
    }

    // ── Session mutations ──────────────────────────────────────────

    public async Task<SessionPayload> RevokeSession(
        RevokeSessionInput input,
        [Service] ISessionManagementService sessionService,
        [Service] ITenantProvider tenantProvider,
        [Service] IEventPublisher eventPublisher,
        CancellationToken ct)
    {
        await sessionService.RevokeSessionAsync(input.SessionId, ct);
        var tenantId = tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        await eventPublisher.PublishAsync(CreateEvent(EventType.GraphQlMutationExecuted, tenantId, "Session", input.SessionId.ToString()), ct);

        return new SessionPayload(true);
    }
}
