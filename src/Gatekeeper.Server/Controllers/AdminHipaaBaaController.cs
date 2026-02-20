using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for HIPAA Business Associate Agreement (BAA) management,
/// PHI access policy management, and break-the-glass emergency access.
/// </summary>
[FeatureGate(FeatureGateKeys.Compliance)]
[ApiController]
[Route("api/v1/admin/compliance/hipaa")]
public sealed class AdminHipaaBaaController : ControllerBase
{
    private readonly IPhiAccessService _phiAccessService;
    private readonly ILogger<AdminHipaaBaaController> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="AdminHipaaBaaController"/>.
    /// </summary>
    public AdminHipaaBaaController(
        IPhiAccessService phiAccessService,
        ILogger<AdminHipaaBaaController> logger)
    {
        _phiAccessService = phiAccessService;
        _logger = logger;
    }

    // ── BAA CRUD ─────────────────────────────────────────────────────

    /// <summary>Lists all Business Associate Agreements.</summary>
    [HttpGet("baa")]
    public async Task<IActionResult> ListBaas(CancellationToken ct)
    {
        IReadOnlyList<BusinessAssociateAgreement> baas = await _phiAccessService.GetBaasAsync(ct);
        return Ok(baas);
    }

    /// <summary>Gets a single BAA by ID.</summary>
    [HttpGet("baa/{id:guid}")]
    public async Task<IActionResult> GetBaa(Guid id, CancellationToken ct)
    {
        BusinessAssociateAgreement? baa = await _phiAccessService.GetBaaAsync(id, ct);
        if (baa is null)
            return Problem(title: "BAA not found", detail: $"No BAA with ID {id}.", statusCode: 404);
        return Ok(baa);
    }

    /// <summary>Creates a new BAA.</summary>
    [HttpPost("baa")]
    public async Task<IActionResult> CreateBaa([FromBody] CreateBaaRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.CounterpartyName))
            return Problem(title: "Validation error", detail: "CounterpartyName is required.", statusCode: 400);

        var baa = new BusinessAssociateAgreement
        {
            CounterpartyName = request.CounterpartyName,
            OrganizationId = request.OrganizationId,
            SignedDate = request.SignedDate ?? DateTime.UtcNow,
            ExpiresAt = request.ExpiresAt,
            DocumentUrl = request.DocumentUrl,
            Status = request.Status ?? "Active"
        };

        BusinessAssociateAgreement created = await _phiAccessService.CreateBaaAsync(baa, ct);
        return Created($"/api/v1/admin/compliance/hipaa/baa/{created.Id}", created);
    }

    /// <summary>Updates an existing BAA.</summary>
    [HttpPut("baa/{id:guid}")]
    public async Task<IActionResult> UpdateBaa(Guid id, [FromBody] UpdateBaaRequest request, CancellationToken ct)
    {
        var baa = new BusinessAssociateAgreement
        {
            Id = id,
            CounterpartyName = request.CounterpartyName ?? string.Empty,
            OrganizationId = request.OrganizationId,
            SignedDate = request.SignedDate ?? DateTime.UtcNow,
            ExpiresAt = request.ExpiresAt,
            DocumentUrl = request.DocumentUrl,
            Status = request.Status ?? "Active"
        };

        BusinessAssociateAgreement? updated = await _phiAccessService.UpdateBaaAsync(baa, ct);
        if (updated is null)
            return Problem(title: "BAA not found", detail: $"No BAA with ID {id}.", statusCode: 404);
        return Ok(updated);
    }

    /// <summary>Deletes a BAA.</summary>
    [HttpDelete("baa/{id:guid}")]
    public async Task<IActionResult> DeleteBaa(Guid id, CancellationToken ct)
    {
        bool deleted = await _phiAccessService.DeleteBaaAsync(id, ct);
        if (!deleted)
            return Problem(title: "BAA not found", detail: $"No BAA with ID {id}.", statusCode: 404);
        return NoContent();
    }

    // ── PHI Access Policies ──────────────────────────────────────────

    /// <summary>Lists all PHI access policies.</summary>
    [HttpGet("phi-policies")]
    public async Task<IActionResult> ListPhiPolicies(CancellationToken ct)
    {
        IReadOnlyList<PhiAccessPolicy> policies = await _phiAccessService.GetPoliciesAsync(ct);
        return Ok(policies);
    }

    /// <summary>Creates a new PHI access policy.</summary>
    [HttpPost("phi-policies")]
    public async Task<IActionResult> CreatePhiPolicy([FromBody] CreatePhiPolicyRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Name) || string.IsNullOrWhiteSpace(request.AllowedPurpose))
            return Problem(title: "Validation error", detail: "Name and AllowedPurpose are required.", statusCode: 400);

        var policy = new PhiAccessPolicy
        {
            Name = request.Name,
            AllowedPurpose = request.AllowedPurpose,
            AllowedRoles = request.AllowedRoles ?? string.Empty,
            ResourcePattern = request.ResourcePattern ?? "*",
            IsActive = request.IsActive ?? true
        };

        PhiAccessPolicy created = await _phiAccessService.CreatePolicyAsync(policy, ct);
        return Created($"/api/v1/admin/compliance/hipaa/phi-policies/{created.Id}", created);
    }

    /// <summary>Deletes a PHI access policy.</summary>
    [HttpDelete("phi-policies/{id:guid}")]
    public async Task<IActionResult> DeletePhiPolicy(Guid id, CancellationToken ct)
    {
        bool deleted = await _phiAccessService.DeletePolicyAsync(id, ct);
        if (!deleted)
            return Problem(title: "Policy not found", detail: $"No PHI access policy with ID {id}.", statusCode: 404);
        return NoContent();
    }

    // ── PHI Access Check + Break-the-Glass ───────────────────────────

    /// <summary>Checks PHI access under minimum necessary rules.</summary>
    [HttpPost("phi-access/check")]
    public async Task<IActionResult> CheckPhiAccess([FromBody] PhiAccessCheckRequest request, CancellationToken ct)
    {
        if (request.UserId == Guid.Empty || string.IsNullOrWhiteSpace(request.ResourceId) || string.IsNullOrWhiteSpace(request.AccessPurpose))
            return Problem(title: "Validation error", detail: "UserId, ResourceId, and AccessPurpose are required.", statusCode: 400);

        bool allowed = await _phiAccessService.CheckPhiAccessAsync(request.UserId, request.ResourceId, request.AccessPurpose, ct);
        return Ok(new { allowed, resource_id = request.ResourceId, access_purpose = request.AccessPurpose });
    }

    /// <summary>Invokes break-the-glass emergency PHI access.</summary>
    [HttpPost("phi-access/break-the-glass")]
    public async Task<IActionResult> BreakTheGlass([FromBody] BreakTheGlassRequest request, CancellationToken ct)
    {
        if (request.UserId == Guid.Empty || string.IsNullOrWhiteSpace(request.ResourceId) || string.IsNullOrWhiteSpace(request.Reason))
            return Problem(title: "Validation error", detail: "UserId, ResourceId, and Reason are required.", statusCode: 400);

        bool granted = await _phiAccessService.BreakTheGlassAsync(request.UserId, request.ResourceId, request.Reason, ct);
        return Ok(new { granted, resource_id = request.ResourceId, access_type = "break_the_glass" });
    }
}

// ── Request DTOs (kept local to avoid proliferating files for admin-only contracts) ──

/// <summary>Request to create a BAA.</summary>
public sealed record CreateBaaRequest(
    string CounterpartyName,
    Guid? OrganizationId = null,
    DateTime? SignedDate = null,
    DateTime? ExpiresAt = null,
    string? DocumentUrl = null,
    string? Status = null);

/// <summary>Request to update a BAA.</summary>
public sealed record UpdateBaaRequest(
    string? CounterpartyName = null,
    Guid? OrganizationId = null,
    DateTime? SignedDate = null,
    DateTime? ExpiresAt = null,
    string? DocumentUrl = null,
    string? Status = null);

/// <summary>Request to create a PHI access policy.</summary>
public sealed record CreatePhiPolicyRequest(
    string Name,
    string AllowedPurpose,
    string? AllowedRoles = null,
    string? ResourcePattern = null,
    bool? IsActive = null);

/// <summary>Request to check PHI access.</summary>
public sealed record PhiAccessCheckRequest(
    Guid UserId,
    string ResourceId,
    string AccessPurpose);

/// <summary>Request for break-the-glass emergency access.</summary>
public sealed record BreakTheGlassRequest(
    Guid UserId,
    string ResourceId,
    string Reason);
