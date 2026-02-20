using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for identity provider management.
/// </summary>
[ApiController]
[Route("api/v1/identity-providers")]
public sealed class AdminIdentityProvidersController : ControllerBase
{
    private readonly IIdentityProviderService _idpService;
    private readonly ITenantProvider _tenantProvider;

    public AdminIdentityProvidersController(
        IIdentityProviderService idpService,
        ITenantProvider tenantProvider)
    {
        _idpService = idpService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>Lists all identity providers.</summary>
    [HttpGet]
    public async Task<IActionResult> List(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<IdentityProvider> providers = await _idpService.ListAsync(tenantId, ct);
        return Ok(providers.Select(MapToResponse));
    }

    /// <summary>Gets an identity provider by ID.</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id, CancellationToken ct)
    {
        IdentityProvider? provider = await _idpService.FindByIdAsync(id, ct);
        if (provider is null)
            return NotFound(ProblemDetailsFor(404, "Identity provider not found."));

        return Ok(MapToResponse(provider));
    }

    /// <summary>Creates a new identity provider.</summary>
    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateIdentityProviderRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var provider = new IdentityProvider
        {
            TenantId = tenantId,
            Name = request.Name,
            DisplayName = request.DisplayName ?? request.Name,
            ProviderType = request.ProviderType,
            IsActive = true,
            IsAutoLinkEnabled = request.IsAutoLinkEnabled,
            Configuration = request.Configuration,
            ClaimMappings = request.ClaimMappings
        };

        IdentityProvider created = await _idpService.CreateAsync(provider, ct);

        return CreatedAtAction(
            nameof(GetById),
            new { id = created.Id },
            MapToResponse(created));
    }

    /// <summary>Updates an existing identity provider.</summary>
    [HttpPut("{id:guid}")]
    public async Task<IActionResult> Update(
        Guid id, [FromBody] UpdateIdentityProviderRequest request, CancellationToken ct)
    {
        IdentityProvider? existing = await _idpService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Identity provider not found."));

        if (request.DisplayName is not null) existing.DisplayName = request.DisplayName;
        if (request.IsActive.HasValue) existing.IsActive = request.IsActive.Value;
        if (request.IsAutoLinkEnabled.HasValue)
            existing.IsAutoLinkEnabled = request.IsAutoLinkEnabled.Value;
        if (request.Configuration is not null) existing.Configuration = request.Configuration;
        if (request.ClaimMappings is not null) existing.ClaimMappings = request.ClaimMappings;

        IdentityProvider updated = await _idpService.UpdateAsync(existing, ct);
        return Ok(MapToResponse(updated));
    }

    /// <summary>Deletes an identity provider.</summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        IdentityProvider? existing = await _idpService.FindByIdAsync(id, ct);
        if (existing is null)
            return NotFound(ProblemDetailsFor(404, "Identity provider not found."));

        await _idpService.DeleteAsync(id, ct);
        return NoContent();
    }

    // ── Helpers ────────────────────────────────────────────────────

    private static object MapToResponse(IdentityProvider p) => new
    {
        p.Id,
        p.TenantId,
        p.Name,
        p.DisplayName,
        ProviderType = p.ProviderType.ToString(),
        p.IsActive,
        p.IsAutoLinkEnabled,
        p.Configuration,
        p.ClaimMappings,
        p.CreatedAt,
        p.UpdatedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status == 404 ? "Not Found" : "Error",
        status,
        detail
    };
}

/// <summary>Request DTO for creating an identity provider.</summary>
public sealed record CreateIdentityProviderRequest
{
    public string Name { get; init; } = string.Empty;
    public string? DisplayName { get; init; }
    public IdentityProviderType ProviderType { get; init; }
    public bool IsAutoLinkEnabled { get; init; }
    public string Configuration { get; init; } = string.Empty;
    public string? ClaimMappings { get; init; }
}

/// <summary>Request DTO for updating an identity provider.</summary>
public sealed record UpdateIdentityProviderRequest
{
    public string? DisplayName { get; init; }
    public bool? IsActive { get; init; }
    public bool? IsAutoLinkEnabled { get; init; }
    public string? Configuration { get; init; }
    public string? ClaimMappings { get; init; }
}
