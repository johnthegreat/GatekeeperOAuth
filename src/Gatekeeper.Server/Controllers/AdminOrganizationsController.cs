using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for organization management, membership, role assignments, and hierarchy.
/// All endpoints require X-Api-Key authentication (AdminApiKeyMiddleware).
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/organizations")]
public sealed class AdminOrganizationsController : ControllerBase
{
    private readonly IOrganizationService _organizationService;
    private readonly IRoleService _roleService;
    private readonly ITenantProvider _tenantProvider;
    private readonly IOrganizationHierarchyService _hierarchyService;

    public AdminOrganizationsController(
        IOrganizationService organizationService,
        IRoleService roleService,
        ITenantProvider tenantProvider,
        IOrganizationHierarchyService hierarchyService)
    {
        _organizationService = organizationService;
        _roleService = roleService;
        _tenantProvider = tenantProvider;
        _hierarchyService = hierarchyService;
    }

    // ── Organization CRUD ──────────────────────────────────────────

    /// <summary>Lists organizations with pagination.</summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<Organization> organizations =
            await _organizationService.ListAsync(tenantId, page, pageSize, ct);
        return Ok(organizations.Select(MapToResponse));
    }

    /// <summary>Gets an organization by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        return Ok(MapToResponse(org));
    }

    /// <summary>Creates a new organization.</summary>
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateOrganizationRequest request, CancellationToken ct)
    {
        var organization = new Organization
        {
            Name = request.Name,
            Description = request.Description,
            Settings = request.Settings
        };

        Organization created = await _organizationService.CreateAsync(organization, ct);

        return CreatedAtAction(
            nameof(GetById),
            new { id = created.Id },
            MapToResponse(created));
    }

    /// <summary>Updates an existing organization.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(
        Guid id, [FromBody] UpdateOrganizationRequest request, CancellationToken ct)
    {
        Organization? existing = await _organizationService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        if (request.Name is not null) existing.Name = request.Name;
        if (request.Description is not null) existing.Description = request.Description;
        if (request.IsActive.HasValue) existing.IsActive = request.IsActive.Value;
        if (request.Settings is not null) existing.Settings = request.Settings;

        Organization updated = await _organizationService.UpdateAsync(existing, ct);
        return Ok(MapToResponse(updated));
    }

    /// <summary>Deletes an organization.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        Organization? existing = await _organizationService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        await _organizationService.DeleteAsync(id, ct);
        return NoContent();
    }

    // ── Membership ─────────────────────────────────────────────────

    /// <summary>Lists members of an organization with pagination.</summary>
    [HttpGet("{id:guid}/members")]
    public async Task<IActionResult> ListMembers(
        Guid id,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        IReadOnlyList<OrganizationMember> members =
            await _organizationService.ListMembersAsync(id, page, pageSize, ct);
        return Ok(members.Select(MapMemberToResponse));
    }

    /// <summary>Adds a member to an organization.</summary>
    [HttpPost("{id:guid}/members")]
    public async Task<IActionResult> AddMember(
        Guid id, [FromBody] AddOrganizationMemberRequest request, CancellationToken ct)
    {
        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        try
        {
            OrganizationMember member = await _organizationService.AddMemberAsync(
                id, request.UserId, request.Role, ct);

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

    /// <summary>Removes a member from an organization.</summary>
    [HttpDelete("{id:guid}/members/{userId:guid}")]
    public async Task<IActionResult> RemoveMember(Guid id, Guid userId, CancellationToken ct)
    {
        try
        {
            await _organizationService.RemoveMemberAsync(id, userId, ct);
            return NoContent();
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not a member"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    // ── Org-Level Role Assignments ────────────────────────────────

    /// <summary>Lists role assignments for members of an organization.</summary>
    [HttpGet("{id:guid}/roles")]
    public async Task<IActionResult> ListOrgRoles(
        Guid id,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        // Collect role assignments for all org members
        IReadOnlyList<OrganizationMember> members =
            await _organizationService.ListMembersAsync(id, 1, 1000, ct);

        var roleAssignments = new List<object>();
        foreach (OrganizationMember member in members)
        {
            IReadOnlyList<UserRole> userRoles =
                await _roleService.ListUserRolesAsync(member.UserId, ct);

            foreach (UserRole ur in userRoles)
            {
                roleAssignments.Add(new
                {
                    ur.Id,
                    ur.UserId,
                    ur.RoleId,
                    RoleName = ur.Role?.Name,
                    ur.AssignedAt,
                    UserName = member.User?.DisplayName
                });
            }
        }

        // Manual pagination over aggregated results
        var paged = roleAssignments
            .Skip((page - 1) * pageSize)
            .Take(pageSize);

        return Ok(paged);
    }

    /// <summary>Assigns a role to a member of an organization.</summary>
    [HttpPost("{id:guid}/roles")]
    public async Task<IActionResult> AssignOrgRole(
        Guid id, [FromBody] AssignOrgRoleRequest request, CancellationToken ct)
    {
        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        // Validate user is a member of the organization
        OrganizationMember? member =
            await _organizationService.GetMemberAsync(id, request.UserId, ct);
        if (member is null)
            return BadRequest(ProblemDetailsFor(400, "User is not a member of this organization."));

        // Validate role exists
        Role? role = await _roleService.FindByIdAsync(request.RoleId, ct);
        if (role is null)
            return NotFound(ProblemDetailsFor(404, "Role not found."));

        try
        {
            UserRole assignment = await _roleService.AssignToUserAsync(request.UserId, request.RoleId, ct);
            return CreatedAtAction(
                nameof(ListOrgRoles),
                new { id },
                new
                {
                    assignment.Id,
                    assignment.UserId,
                    assignment.RoleId,
                    RoleName = role.Name,
                    assignment.AssignedAt
                });
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(ProblemDetailsFor(409, ex.Message));
        }
    }

    /// <summary>Removes a role assignment from an organization member.</summary>
    [HttpDelete("{id:guid}/roles/{userId:guid}/{roleId:guid}")]
    public async Task<IActionResult> RemoveOrgRole(
        Guid id, Guid userId, Guid roleId, CancellationToken ct)
    {
        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        OrganizationMember? member =
            await _organizationService.GetMemberAsync(id, userId, ct);
        if (member is null)
            return BadRequest(ProblemDetailsFor(400, "User is not a member of this organization."));

        try
        {
            await _roleService.RemoveFromUserAsync(userId, roleId, ct);
            return NoContent();
        }
        catch (InvalidOperationException ex)
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    // ── Hierarchy ──────────────────────────────────────────────────

    /// <summary>Returns all ancestors of the specified organization, ordered from immediate parent to root.</summary>
    [HttpGet("{id:guid}/ancestors")]
    public async Task<IActionResult> GetAncestors(Guid id, CancellationToken ct)
    {
        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        List<Organization> ancestors = await _hierarchyService.GetAncestorsAsync(id, ct);
        return Ok(ancestors.Select(MapToResponse));
    }

    /// <summary>Returns all descendants of the specified organization in breadth-first order.</summary>
    [HttpGet("{id:guid}/descendants")]
    public async Task<IActionResult> GetDescendants(Guid id, CancellationToken ct)
    {
        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        List<Organization> descendants = await _hierarchyService.GetDescendantsAsync(id, ct);
        return Ok(descendants.Select(MapToResponse));
    }

    /// <summary>Moves an organization to a new parent (or promotes to root when newParentId is null).</summary>
    [HttpPost("{id:guid}/move")]
    public async Task<IActionResult> MoveOrganization(
        Guid id, [FromBody] MoveOrganizationRequest request, CancellationToken ct)
    {
        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        try
        {
            await _hierarchyService.MoveAsync(id, request.NewParentId, ct);
            Organization? updated = await _organizationService.FindByIdAsync(id, ct);
            return Ok(MapToResponse(updated!));
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    /// <summary>Returns the depth of the specified organization in its hierarchy (root = 0).</summary>
    [HttpGet("{id:guid}/depth")]
    public async Task<IActionResult> GetDepth(Guid id, CancellationToken ct)
    {
        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        int depth = await _hierarchyService.GetDepthAsync(id, ct);
        return Ok(new { organizationId = id, depth });
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static object MapToResponse(Organization o) => new
    {
        o.Id,
        o.TenantId,
        o.Name,
        o.Slug,
        o.Description,
        o.IsActive,
        o.Settings,
        o.ParentOrganizationId,
        o.CustomDomain,
        o.LogoUrl,
        o.CreatedAt,
        o.UpdatedAt
    };

    private static object MapMemberToResponse(OrganizationMember m) => new
    {
        m.Id,
        m.OrganizationId,
        m.UserId,
        Role = m.Role.ToString(),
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

/// <summary>Request DTO for creating an organization.</summary>
public sealed record CreateOrganizationRequest
{
    public string Name { get; init; } = string.Empty;
    public string? Description { get; init; }
    public string? Settings { get; init; }
}

/// <summary>Request DTO for updating an organization.</summary>
public sealed record UpdateOrganizationRequest
{
    public string? Name { get; init; }
    public string? Description { get; init; }
    public bool? IsActive { get; init; }
    public string? Settings { get; init; }
}

/// <summary>Request DTO for adding a member to an organization.</summary>
public sealed record AddOrganizationMemberRequest
{
    public Guid UserId { get; init; }
    public OrganizationMemberRole Role { get; init; }
}

/// <summary>Request DTO for assigning a role to an organization member.</summary>
public sealed record AssignOrgRoleRequest
{
    public Guid UserId { get; init; }
    public Guid RoleId { get; init; }
}

/// <summary>Request DTO for moving an organization to a new parent.</summary>
public sealed record MoveOrganizationRequest
{
    /// <summary>The new parent organization ID, or null to promote the organization to a root.</summary>
    public Guid? NewParentId { get; init; }
}
