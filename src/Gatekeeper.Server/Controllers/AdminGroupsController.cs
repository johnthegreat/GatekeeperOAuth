using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for group management, membership, and dynamic group evaluation.
/// All endpoints require X-Api-Key authentication (AdminApiKeyMiddleware).
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/groups")]
public sealed class AdminGroupsController : ControllerBase
{
    private readonly IGroupService _groupService;
    private readonly IDynamicGroupService _dynamicGroupService;
    private readonly ITenantProvider _tenantProvider;

    public AdminGroupsController(
        IGroupService groupService,
        IDynamicGroupService dynamicGroupService,
        ITenantProvider tenantProvider)
    {
        _groupService = groupService;
        _dynamicGroupService = dynamicGroupService;
        _tenantProvider = tenantProvider;
    }

    // ── Group CRUD ─────────────────────────────────────────────────

    /// <summary>Lists groups with pagination.</summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<Group> groups = await _groupService.ListAsync(tenantId, page, pageSize, ct);
        return Ok(groups.Select(MapToResponse));
    }

    /// <summary>Gets a group by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        Group? group = await _groupService.FindByIdAsync(id, ct);
        if (group is null)
            return NotFound(ProblemDetailsFor(404, "Group not found."));

        return Ok(MapToResponse(group));
    }

    /// <summary>Creates a new group. Set IsDynamic=true and provide a MembershipRule to create a dynamic group.</summary>
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateGroupRequest request, CancellationToken ct)
    {
        var group = new Group
        {
            Name = request.Name,
            DisplayName = request.DisplayName,
            Description = request.Description,
            IsDynamic = request.IsDynamic,
            MembershipRule = request.MembershipRule
        };

        Group created = await _groupService.CreateAsync(group, ct);

        return CreatedAtAction(
            nameof(GetById),
            new { id = created.Id },
            MapToResponse(created));
    }

    /// <summary>Updates an existing group.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(
        Guid id, [FromBody] UpdateGroupRequest request, CancellationToken ct)
    {
        Group? existing = await _groupService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Group not found."));

        if (request.Name is not null) existing.Name = request.Name;
        if (request.DisplayName is not null) existing.DisplayName = request.DisplayName;
        if (request.Description is not null) existing.Description = request.Description;
        if (request.IsActive.HasValue) existing.IsActive = request.IsActive.Value;
        if (request.IsDynamic.HasValue) existing.IsDynamic = request.IsDynamic.Value;
        if (request.MembershipRule is not null) existing.MembershipRule = request.MembershipRule;

        Group updated = await _groupService.UpdateAsync(existing, ct);
        return Ok(MapToResponse(updated));
    }

    /// <summary>Deletes a group.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        Group? existing = await _groupService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Group not found."));

        await _groupService.DeleteAsync(id, ct);
        return NoContent();
    }

    // ── Membership ─────────────────────────────────────────────────

    /// <summary>Lists members of a group with pagination.</summary>
    [HttpGet("{id:guid}/members")]
    public async Task<IActionResult> ListMembers(
        Guid id,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        Group? group = await _groupService.FindByIdAsync(id, ct);
        if (group is null)
            return NotFound(ProblemDetailsFor(404, "Group not found."));

        IReadOnlyList<GroupMember> members =
            await _groupService.ListMembersAsync(id, page, pageSize, ct);
        return Ok(members.Select(MapMemberToResponse));
    }

    /// <summary>Adds a member to a group.</summary>
    [HttpPost("{id:guid}/members")]
    public async Task<IActionResult> AddMember(
        Guid id, [FromBody] AddGroupMemberRequest request, CancellationToken ct)
    {
        Group? group = await _groupService.FindByIdAsync(id, ct);
        if (group is null)
            return NotFound(ProblemDetailsFor(404, "Group not found."));

        try
        {
            GroupMember member = await _groupService.AddMemberAsync(id, request.UserId, ct);

            return CreatedAtAction(
                nameof(ListMembers),
                new { id },
                MapMemberToResponse(member));
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("already a member"))
        {
            return Conflict(ProblemDetailsFor(409, ex.Message));
        }
    }

    /// <summary>Removes a member from a group.</summary>
    [HttpDelete("{id:guid}/members/{userId:guid}")]
    public async Task<IActionResult> RemoveMember(Guid id, Guid userId, CancellationToken ct)
    {
        try
        {
            await _groupService.RemoveMemberAsync(id, userId, ct);
            return NoContent();
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not a member"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    // ── Dynamic Group Evaluation ───────────────────────────────────

    /// <summary>
    /// Evaluates the membership rule of a dynamic group and returns the list of matching user IDs.
    /// Does NOT modify group membership — use the sync endpoint to apply changes.
    /// </summary>
    [HttpGet("{id:guid}/evaluate")]
    public async Task<IActionResult> EvaluateMembership(Guid id, CancellationToken ct)
    {
        Group? group = await _groupService.FindByIdAsync(id, ct);
        if (group is null)
            return NotFound(ProblemDetailsFor(404, "Group not found."));

        if (!group.IsDynamic)
            return BadRequest(ProblemDetailsFor(400, "Group is not dynamic."));

        List<Guid> matchingUserIds =
            await _dynamicGroupService.EvaluateMembershipRuleAsync(id, ct);

        return Ok(new { groupId = id, matchingUserIds });
    }

    /// <summary>
    /// Synchronises membership of a dynamic group by applying the membership rule.
    /// Adds users who match the rule and removes those who no longer match.
    /// </summary>
    [HttpPost("{id:guid}/sync")]
    public async Task<IActionResult> SyncMembership(Guid id, CancellationToken ct)
    {
        Group? group = await _groupService.FindByIdAsync(id, ct);
        if (group is null)
            return NotFound(ProblemDetailsFor(404, "Group not found."));

        if (!group.IsDynamic)
            return BadRequest(ProblemDetailsFor(400, "Group is not dynamic."));

        await _dynamicGroupService.SyncDynamicGroupMembersAsync(id, ct);

        return Ok(new { groupId = id, message = "Dynamic group membership synced." });
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static object MapToResponse(Group g) => new
    {
        g.Id,
        g.TenantId,
        g.Name,
        g.DisplayName,
        g.Description,
        g.IsActive,
        g.IsDynamic,
        g.MembershipRule,
        MemberCount = g.Members?.Count ?? 0,
        g.CreatedAt,
        g.UpdatedAt
    };

    private static object MapMemberToResponse(GroupMember m) => new
    {
        m.Id,
        m.GroupId,
        m.UserId,
        m.JoinedAt,
        UserName = m.User?.DisplayName
    };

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

/// <summary>Request DTO for creating a group.</summary>
public sealed record CreateGroupRequest
{
    public string Name { get; init; } = string.Empty;
    public string? DisplayName { get; init; }
    public string? Description { get; init; }

    /// <summary>When true, membership is determined by <see cref="MembershipRule"/>.</summary>
    public bool IsDynamic { get; init; }

    /// <summary>
    /// JSON-encoded rule evaluated against user attributes.
    /// Example: <c>{"attribute":"department","operator":"equals","value":"Engineering"}</c>.
    /// Only applicable when <see cref="IsDynamic"/> is <c>true</c>.
    /// </summary>
    public string? MembershipRule { get; init; }
}

/// <summary>Request DTO for updating a group.</summary>
public sealed record UpdateGroupRequest
{
    public string? Name { get; init; }
    public string? DisplayName { get; init; }
    public string? Description { get; init; }
    public bool? IsActive { get; init; }

    /// <summary>Converts a static group to dynamic (or vice versa).</summary>
    public bool? IsDynamic { get; init; }

    /// <summary>Updates the membership rule for a dynamic group.</summary>
    public string? MembershipRule { get; init; }
}

/// <summary>Request DTO for adding a member to a group.</summary>
public sealed record AddGroupMemberRequest
{
    public Guid UserId { get; init; }
}
