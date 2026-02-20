using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for managing user role and group assignments.
/// All endpoints require X-Api-Key authentication (AdminApiKeyMiddleware).
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/users/{userId:guid}")]
public sealed class AdminUserRolesGroupsController : ControllerBase
{
    private readonly IRoleService _roleService;
    private readonly IGroupService _groupService;
    private readonly IUserService _userService;

    public AdminUserRolesGroupsController(
        IRoleService roleService,
        IGroupService groupService,
        IUserService userService)
    {
        _roleService = roleService;
        _groupService = groupService;
        _userService = userService;
    }

    // ── User Roles ─────────────────────────────────────────────────

    /// <summary>Lists roles assigned to a user.</summary>
    [HttpGet("roles")]
    public async Task<IActionResult> ListUserRoles(Guid userId, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        IReadOnlyList<UserRole> roles = await _roleService.ListUserRolesAsync(userId, ct);

        return Ok(roles.Select(ur => new
        {
            ur.Id,
            ur.UserId,
            ur.RoleId,
            RoleName = ur.Role?.Name,
            RoleDisplayName = ur.Role?.DisplayName,
            ur.AssignedAt
        }));
    }

    /// <summary>Assigns a role to a user.</summary>
    [HttpPost("roles")]
    public async Task<IActionResult> AssignRole(
        Guid userId, [FromBody] AssignUserRoleRequest request, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        Role? role = await _roleService.FindByIdAsync(request.RoleId, ct);
        if (role is null)
            return NotFound(ProblemDetailsFor(404, "Role not found."));

        try
        {
            UserRole assignment = await _roleService.AssignToUserAsync(userId, request.RoleId, ct);

            return CreatedAtAction(
                nameof(ListUserRoles),
                new { userId },
                new
                {
                    assignment.Id,
                    assignment.UserId,
                    assignment.RoleId,
                    RoleName = role.Name,
                    assignment.AssignedAt
                });
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("already assigned"))
        {
            return Conflict(ProblemDetailsFor(409, ex.Message));
        }
    }

    /// <summary>Removes a role from a user.</summary>
    [HttpDelete("roles/{roleId:guid}")]
    public async Task<IActionResult> RemoveRole(Guid userId, Guid roleId, CancellationToken ct)
    {
        try
        {
            await _roleService.RemoveFromUserAsync(userId, roleId, ct);
            return NoContent();
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not assigned"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    // ── User Groups ────────────────────────────────────────────────

    /// <summary>Lists groups a user belongs to.</summary>
    [HttpGet("groups")]
    public async Task<IActionResult> ListUserGroups(Guid userId, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        IReadOnlyList<Group> groups = await _groupService.ListUserGroupsAsync(userId, ct);

        return Ok(groups.Select(g => new
        {
            g.Id,
            g.Name,
            g.DisplayName,
            g.Description,
            g.IsActive
        }));
    }

    /// <summary>Adds a user to a group.</summary>
    [HttpPost("groups")]
    public async Task<IActionResult> AddToGroup(
        Guid userId, [FromBody] AddUserToGroupRequest request, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        Group? group = await _groupService.FindByIdAsync(request.GroupId, ct);
        if (group is null)
            return NotFound(ProblemDetailsFor(404, "Group not found."));

        try
        {
            GroupMember member = await _groupService.AddMemberAsync(request.GroupId, userId, ct);

            return CreatedAtAction(
                nameof(ListUserGroups),
                new { userId },
                new
                {
                    member.Id,
                    member.GroupId,
                    member.UserId,
                    GroupName = group.Name,
                    member.JoinedAt
                });
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("already a member"))
        {
            return Conflict(ProblemDetailsFor(409, ex.Message));
        }
    }

    /// <summary>Removes a user from a group.</summary>
    [HttpDelete("groups/{groupId:guid}")]
    public async Task<IActionResult> RemoveFromGroup(Guid userId, Guid groupId, CancellationToken ct)
    {
        try
        {
            await _groupService.RemoveMemberAsync(groupId, userId, ct);
            return NoContent();
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not a member"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    // ── Effective Permissions ──────────────────────────────────────

    /// <summary>Gets all effective permissions for a user (direct + group-inherited).</summary>
    [HttpGet("permissions")]
    public async Task<IActionResult> GetEffectivePermissions(Guid userId, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        IReadOnlyList<string> permissions =
            await _roleService.GetEffectivePermissionsAsync(userId, ct);

        return Ok(new { userId, permissions });
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status switch
        {
            404 => "Not Found",
            409 => "Conflict",
            _ => "Error"
        },
        status,
        detail
    };
}

/// <summary>Request DTO for assigning a role to a user.</summary>
public sealed record AssignUserRoleRequest
{
    public Guid RoleId { get; init; }
}

/// <summary>Request DTO for adding a user to a group.</summary>
public sealed record AddUserToGroupRequest
{
    public Guid GroupId { get; init; }
}
