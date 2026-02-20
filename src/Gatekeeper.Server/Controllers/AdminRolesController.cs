using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for role and permission management.
/// All endpoints require X-Api-Key authentication (AdminApiKeyMiddleware).
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/roles")]
public sealed class AdminRolesController : ControllerBase
{
    private readonly IRoleService _roleService;
    private readonly ITenantProvider _tenantProvider;

    public AdminRolesController(
        IRoleService roleService,
        ITenantProvider tenantProvider)
    {
        _roleService = roleService;
        _tenantProvider = tenantProvider;
    }

    // ── Role CRUD ──────────────────────────────────────────────────

    /// <summary>Lists roles with pagination.</summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<Role> roles = await _roleService.ListAsync(tenantId, page, pageSize, ct);
        return Ok(roles.Select(MapToResponse));
    }

    /// <summary>Gets a role by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        Role? role = await _roleService.FindByIdAsync(id, ct);
        if (role is null)
            return NotFound(ProblemDetailsFor(404, "Role not found."));

        return Ok(MapToResponse(role));
    }

    /// <summary>Creates a new role.</summary>
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateRoleRequest request, CancellationToken ct)
    {
        var role = new Role
        {
            Name = request.Name,
            DisplayName = request.DisplayName,
            Description = request.Description
        };

        Role created = await _roleService.CreateAsync(role, ct);

        return CreatedAtAction(
            nameof(GetById),
            new { id = created.Id },
            MapToResponse(created));
    }

    /// <summary>Updates an existing role.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(
        Guid id, [FromBody] UpdateRoleRequest request, CancellationToken ct)
    {
        Role? existing = await _roleService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Role not found."));

        if (request.Name is not null) existing.Name = request.Name;
        if (request.DisplayName is not null) existing.DisplayName = request.DisplayName;
        if (request.Description is not null) existing.Description = request.Description;
        if (request.IsActive.HasValue) existing.IsActive = request.IsActive.Value;

        Role updated = await _roleService.UpdateAsync(existing, ct);
        return Ok(MapToResponse(updated));
    }

    /// <summary>Deletes a role.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        Role? existing = await _roleService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Role not found."));

        await _roleService.DeleteAsync(id, ct);
        return NoContent();
    }

    // ── Permissions ────────────────────────────────────────────────

    /// <summary>Lists permissions for a role.</summary>
    [HttpGet("{id:guid}/permissions")]
    public async Task<IActionResult> ListPermissions(Guid id, CancellationToken ct)
    {
        Role? role = await _roleService.FindByIdAsync(id, ct);
        if (role is null)
            return NotFound(ProblemDetailsFor(404, "Role not found."));

        IReadOnlyList<RolePermission> permissions =
            await _roleService.ListPermissionsAsync(id, ct);

        return Ok(permissions.Select(MapPermissionToResponse));
    }

    /// <summary>Adds a permission to a role.</summary>
    [HttpPost("{id:guid}/permissions")]
    public async Task<IActionResult> AddPermission(
        Guid id, [FromBody] AddPermissionRequest request, CancellationToken ct)
    {
        Role? role = await _roleService.FindByIdAsync(id, ct);
        if (role is null)
            return NotFound(ProblemDetailsFor(404, "Role not found."));

        try
        {
            RolePermission permission =
                await _roleService.AddPermissionAsync(id, request.Permission, ct);

            return CreatedAtAction(
                nameof(ListPermissions),
                new { id },
                MapPermissionToResponse(permission));
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("already assigned"))
        {
            return Conflict(ProblemDetailsFor(409, ex.Message));
        }
    }

    /// <summary>Removes a permission from a role.</summary>
    [HttpDelete("{id:guid}/permissions/{permissionId:guid}")]
    public async Task<IActionResult> RemovePermission(
        Guid id, Guid permissionId, CancellationToken ct)
    {
        try
        {
            await _roleService.RemovePermissionAsync(id, permissionId, ct);
            return NoContent();
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static object MapToResponse(Role r) => new
    {
        r.Id,
        r.TenantId,
        r.Name,
        r.DisplayName,
        r.Description,
        r.IsActive,
        Permissions = r.Permissions?.Select(p => p.Permission) ?? [],
        r.CreatedAt,
        r.UpdatedAt
    };

    private static object MapPermissionToResponse(RolePermission rp) => new
    {
        rp.Id,
        rp.RoleId,
        rp.Permission,
        rp.CreatedAt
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

/// <summary>Request DTO for creating a role.</summary>
public sealed record CreateRoleRequest
{
    public string Name { get; init; } = string.Empty;
    public string? DisplayName { get; init; }
    public string? Description { get; init; }
}

/// <summary>Request DTO for updating a role.</summary>
public sealed record UpdateRoleRequest
{
    public string? Name { get; init; }
    public string? DisplayName { get; init; }
    public string? Description { get; init; }
    public bool? IsActive { get; init; }
}

/// <summary>Request DTO for adding a permission to a role.</summary>
public sealed record AddPermissionRequest
{
    public string Permission { get; init; } = string.Empty;
}
