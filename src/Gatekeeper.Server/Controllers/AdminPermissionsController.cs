using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for fine-grained permission management.
/// All endpoints require X-Api-Key authentication (AdminApiKeyMiddleware).
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/admin/permissions")]
public sealed class AdminPermissionsController : ControllerBase
{
    private readonly IPermissionService _permissionService;
    private readonly ITenantProvider _tenantProvider;

    /// <summary>
    /// Initializes a new instance of <see cref="AdminPermissionsController"/>.
    /// </summary>
    public AdminPermissionsController(
        IPermissionService permissionService,
        ITenantProvider tenantProvider)
    {
        _permissionService = permissionService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>Lists all permissions with pagination.</summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 25,
        CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<Permission> permissions = await _permissionService.ListAsync(tenantId, page, pageSize, ct);
        return Ok(permissions.Select(MapToResponse));
    }

    /// <summary>Gets a permission by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        Permission? permission = await _permissionService.GetByIdAsync(id, ct);
        if (permission is null)
            return NotFound(ProblemDetailsFor(404, "Permission not found."));

        return Ok(MapToResponse(permission));
    }

    /// <summary>Creates a new permission.</summary>
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreatePermissionRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Name))
            return BadRequest(ProblemDetailsFor(400, "Permission name is required."));

        if (string.IsNullOrWhiteSpace(request.Resource))
            return BadRequest(ProblemDetailsFor(400, "Resource is required."));

        if (string.IsNullOrWhiteSpace(request.Action))
            return BadRequest(ProblemDetailsFor(400, "Action is required."));

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // Check for duplicate name.
        Permission? existing = await _permissionService.GetByNameAsync(tenantId, request.Name, ct);
        if (existing is not null)
            return Conflict(ProblemDetailsFor(409, $"Permission '{request.Name}' already exists."));

        var permission = new Permission
        {
            TenantId = tenantId,
            Name = request.Name,
            Description = request.Description,
            Resource = request.Resource,
            Action = request.Action
        };

        Permission created = await _permissionService.CreateAsync(permission, ct);

        return CreatedAtAction(
            nameof(GetById),
            new { id = created.Id },
            MapToResponse(created));
    }

    /// <summary>Deletes a permission.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        Permission? existing = await _permissionService.GetByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Permission not found."));

        await _permissionService.DeleteAsync(id, ct);
        return NoContent();
    }

    /// <summary>Batch assigns permissions to a role.</summary>
    [HttpPost("/api/v1/admin/roles/{roleId:guid}/permissions/batch")]
    public async Task<IActionResult> BatchAssign(
        Guid roleId, [FromBody] BatchAssignPermissionsRequest request, CancellationToken ct)
    {
        if (request.Permissions is null || request.Permissions.Count == 0)
            return BadRequest(ProblemDetailsFor(400, "At least one permission name is required."));

        try
        {
            IReadOnlyList<RolePermission> assigned =
                await _permissionService.BatchAssignToRoleAsync(roleId, request.Permissions, ct);

            return Ok(new
            {
                AssignedCount = assigned.Count,
                Permissions = assigned.Select(rp => new
                {
                    rp.Id,
                    rp.RoleId,
                    rp.Permission,
                    rp.CreatedAt
                })
            });
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static object MapToResponse(Permission p) => new
    {
        p.Id,
        p.TenantId,
        p.Name,
        p.Description,
        p.Resource,
        p.Action,
        p.CreatedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status switch
        {
            400 => "Bad Request",
            404 => "Not Found",
            409 => "Conflict",
            _ => "Error"
        },
        status,
        detail
    };
}

/// <summary>Request DTO for creating a permission.</summary>
public sealed record CreatePermissionRequest
{
    /// <summary>Permission name (e.g., "users:read").</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>Optional description.</summary>
    public string? Description { get; init; }

    /// <summary>Resource this permission applies to (e.g., "users").</summary>
    public string Resource { get; init; } = string.Empty;

    /// <summary>Action this permission grants (e.g., "read").</summary>
    public string Action { get; init; } = string.Empty;
}

/// <summary>Request DTO for batch assigning permissions to a role.</summary>
public sealed record BatchAssignPermissionsRequest
{
    /// <summary>List of permission names to assign.</summary>
    public IReadOnlyList<string> Permissions { get; init; } = [];
}
