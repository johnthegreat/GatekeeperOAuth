using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// FAPI 2.0 Grant Management API.
/// Provides endpoints for managing the lifecycle of authorization grants.
/// See: OpenID Connect Grant Management for OAuth 2.0.
/// </summary>
[ApiController]
[Route("connect/grants")]
public sealed class GrantManagementController : ControllerBase
{
    private readonly IGrantManagementService _grantService;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<GrantManagementController> _logger;

    public GrantManagementController(
        IGrantManagementService grantService,
        ITenantProvider tenantProvider,
        ILogger<GrantManagementController> logger)
    {
        _grantService = grantService;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <summary>
    /// POST /connect/grants — Create a new grant.
    /// </summary>
    [HttpPost]
    [Produces("application/json")]
    public async Task<IActionResult> CreateGrant([FromBody] CreateGrantRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.ClientId) || request.UserId == Guid.Empty)
        {
            return BadRequest(new { error = "invalid_request", error_description = "client_id and user_id are required." });
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        string? authDetailsJson = request.AuthorizationDetails is not null
            ? JsonSerializer.Serialize(request.AuthorizationDetails)
            : null;

        Grant grant = await _grantService.CreateGrantAsync(
            tenantId, Guid.Parse(request.ClientId), request.UserId,
            request.Scopes ?? string.Empty, authDetailsJson, ct);

        string location = $"{Request.Scheme}://{Request.Host}/connect/grants/{grant.Id}";
        Response.Headers.Location = location;

        return Created(location, MapToResponse(grant));
    }

    /// <summary>
    /// GET /connect/grants/{id} — Retrieve a grant by ID.
    /// </summary>
    [HttpGet("{id:guid}")]
    [Produces("application/json")]
    public async Task<IActionResult> GetGrant(Guid id, CancellationToken ct)
    {
        Grant? grant = await _grantService.GetGrantAsync(id, ct);
        if (grant is null)
            return NotFound(new { error = "not_found", error_description = "Grant not found." });

        return Ok(MapToResponse(grant));
    }

    /// <summary>
    /// DELETE /connect/grants/{id} — Revoke a grant.
    /// </summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> RevokeGrant(Guid id, CancellationToken ct)
    {
        bool revoked = await _grantService.RevokeGrantAsync(id, ct);
        if (!revoked)
            return NotFound(new { error = "not_found", error_description = "Grant not found or already revoked." });

        return NoContent();
    }

    private static object MapToResponse(Grant grant) => new
    {
        grant_id = grant.Id,
        client_id = grant.ClientId,
        user_id = grant.UserId,
        scopes = grant.Scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries),
        authorization_details = grant.AuthorizationDetailsJson is not null
            ? JsonSerializer.Deserialize<JsonElement>(grant.AuthorizationDetailsJson)
            : (JsonElement?)null,
        is_active = grant.IsActive,
        created_at = grant.CreatedAt,
        updated_at = grant.UpdatedAt
    };
}

/// <summary>
/// Request DTO for creating a new grant via the Grant Management API.
/// </summary>
public sealed record CreateGrantRequest
{
    public string? ClientId { get; init; }
    public Guid UserId { get; init; }
    public string? Scopes { get; init; }
    public object? AuthorizationDetails { get; init; }
}
