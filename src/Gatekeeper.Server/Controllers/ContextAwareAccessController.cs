using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Context-aware access evaluation endpoint for service mesh integration.
/// </summary>
[ApiController]
[Route("api/v1/auth")]
public sealed class ContextAwareAccessController : ControllerBase
{
    private readonly IServiceMeshAuthAdapter _adapter;
    private readonly ITenantProvider _tenantProvider;

    public ContextAwareAccessController(
        IServiceMeshAuthAdapter adapter,
        ITenantProvider tenantProvider)
    {
        _adapter = adapter;
        _tenantProvider = tenantProvider;
    }

    /// <summary>
    /// Evaluate context-aware access for a service mesh request.
    /// POST /api/v1/auth/context-aware-access
    /// </summary>
    [HttpPost("context-aware-access")]
    public async Task<IActionResult> Evaluate(
        [FromBody] ContextAwareAccessRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrEmpty(request.TargetService))
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid request",
                Detail = "target_service is required.",
                Status = 400
            });

        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        var result = await _adapter.EvaluateAccessAsync(request, tenantId, ct);

        return result.Allowed ? Ok(result) : StatusCode(403, result);
    }
}
