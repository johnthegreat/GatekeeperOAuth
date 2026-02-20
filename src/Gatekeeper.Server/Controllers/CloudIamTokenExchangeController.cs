using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Exchanges Gatekeeper access tokens for cloud-native IAM credentials.
/// </summary>
[FeatureGate(FeatureGateKeys.CloudIam)]
[ApiController]
[Route("api/v1/token/exchange")]
public sealed class CloudIamTokenExchangeController : ControllerBase
{
    private readonly ICloudIamTokenExchangeService _service;
    private readonly ITenantProvider _tenantProvider;

    public CloudIamTokenExchangeController(
        ICloudIamTokenExchangeService service,
        ITenantProvider tenantProvider)
    {
        _service = service;
        _tenantProvider = tenantProvider;
    }

    /// <summary>
    /// Exchange a Gatekeeper token for cloud-native credentials.
    /// POST /api/v1/token/exchange/cloud
    /// </summary>
    [HttpPost("cloud")]
    public async Task<IActionResult> ExchangeToken(
        [FromBody] CloudIamExchangeRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrEmpty(request.SubjectToken))
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid request",
                Detail = "subject_token is required.",
                Status = 400
            });

        if (string.IsNullOrEmpty(request.Provider))
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid request",
                Detail = "provider is required (aws, azure, or gcp).",
                Status = 400
            });

        var tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // TODO: Extract client ID from authenticated context
        // For now, derive from the subject token
        var clientId = Guid.Empty;

        var result = await _service.ExchangeAsync(request, clientId, tenantId, ct);

        if (!result.Success)
            return BadRequest(new { error = result.Error, error_description = result.ErrorDescription });

        return Ok(result);
    }
}
