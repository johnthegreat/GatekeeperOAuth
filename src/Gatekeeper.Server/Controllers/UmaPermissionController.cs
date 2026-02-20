using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// UMA 2.0 Permission Endpoint (UMA 2.0 §3.3).
/// Resource servers call this to create permission tickets.
/// </summary>
[FeatureGate(FeatureGateKeys.Uma)]
[ApiController]
[Route("uma/permission")]
public sealed class UmaPermissionController : ControllerBase
{
    private readonly IUmaPermissionService _permissionService;
    private readonly ITenantProvider _tenantProvider;

    public UmaPermissionController(IUmaPermissionService permissionService, ITenantProvider tenantProvider)
    {
        _permissionService = permissionService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>Request a permission ticket for a resource.</summary>
    [HttpPost]
    public async Task<IActionResult> CreateTicket([FromBody] UmaPermissionRequest[] requests, CancellationToken ct)
    {
        if (requests.Length == 0)
            return BadRequest(new { error = "invalid_request", error_description = "At least one permission must be requested." });

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // For simplicity, create a single ticket for the first permission.
        // A full implementation would batch multiple resources into one ticket.
        UmaPermissionRequest first = requests[0];
        UmaPermissionTicket ticket = await _permissionService.CreateTicketAsync(
            tenantId, first.ResourceId, first.ClientId, first.Scopes, ct);

        return Created("", new { ticket = ticket.Ticket });
    }
}

/// <summary>Permission request body per UMA 2.0 spec.</summary>
public sealed record UmaPermissionRequest(
    Guid ResourceId,
    Guid ClientId,
    string Scopes);
