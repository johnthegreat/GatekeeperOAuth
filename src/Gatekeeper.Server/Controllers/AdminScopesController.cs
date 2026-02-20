using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for scope management.
/// </summary>
[ApiController]
[Route("api/v1/scopes")]
public sealed class AdminScopesController : ControllerBase
{
    private readonly IScopeService _scopeService;
    private readonly ITenantProvider _tenantProvider;

    public AdminScopesController(
        IScopeService scopeService,
        ITenantProvider tenantProvider)
    {
        _scopeService = scopeService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>Lists all scopes.</summary>
    [HttpGet]
    public async Task<IActionResult> List(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<Scope> scopes = await _scopeService.ListAsync(tenantId, ct);
        return Ok(scopes.Select(MapToResponse));
    }

    /// <summary>Gets a scope by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        Scope? scope = await _scopeService.FindByIdAsync(id, ct);
        if (scope is null)
            return NotFound(ProblemDetailsFor(404, "Scope not found."));

        return Ok(MapToResponse(scope));
    }

    /// <summary>Creates a new scope.</summary>
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateScopeRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var scope = new Scope
        {
            TenantId = tenantId,
            Name = request.Name,
            DisplayName = request.DisplayName ?? request.Name,
            Description = request.Description,
            IsStandard = request.IsStandard,
            Claims = request.Claims,
            IsActive = true
        };

        Scope created = await _scopeService.CreateAsync(scope, ct);

        return CreatedAtAction(
            nameof(GetById),
            new { id = created.Id },
            MapToResponse(created));
    }

    /// <summary>Updates an existing scope.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(
        Guid id, [FromBody] UpdateScopeRequest request, CancellationToken ct)
    {
        Scope? existing = await _scopeService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Scope not found."));

        if (request.DisplayName is not null) existing.DisplayName = request.DisplayName;
        if (request.Description is not null) existing.Description = request.Description;
        if (request.IsActive.HasValue) existing.IsActive = request.IsActive.Value;
        if (request.Claims is not null) existing.Claims = request.Claims;

        Scope updated = await _scopeService.UpdateAsync(existing, ct);
        return Ok(MapToResponse(updated));
    }

    /// <summary>Deletes a scope.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        Scope? existing = await _scopeService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Scope not found."));

        await _scopeService.DeleteAsync(id, ct);
        return NoContent();
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static object MapToResponse(Scope s) => new
    {
        s.Id,
        s.Name,
        s.DisplayName,
        s.Description,
        s.IsStandard,
        s.Claims,
        s.IsActive,
        s.CreatedAt,
        s.UpdatedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status == 404 ? "Not Found" : "Error",
        status,
        detail
    };
}

/// <summary>Request DTO for creating a scope.</summary>
public sealed record CreateScopeRequest
{
    public string Name { get; init; } = string.Empty;
    public string? DisplayName { get; init; }
    public string? Description { get; init; }
    public bool IsStandard { get; init; }
    public string? Claims { get; init; }
}

/// <summary>Request DTO for updating a scope.</summary>
public sealed record UpdateScopeRequest
{
    public string? DisplayName { get; init; }
    public string? Description { get; init; }
    public bool? IsActive { get; init; }
    public string? Claims { get; init; }
}
