using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// UMA 2.0 Claims Gathering endpoint.
/// Allows the requesting party to provide required claims to satisfy UMA policies.
/// </summary>
[FeatureGate(FeatureGateKeys.Uma)]
[ApiController]
[Route("uma/claims")]
public sealed class UmaClaimsController : ControllerBase
{
    private readonly IUmaClaimsInteractionService _claimsService;
    private readonly ITenantProvider _tenantProvider;

    public UmaClaimsController(IUmaClaimsInteractionService claimsService, ITenantProvider tenantProvider)
    {
        _claimsService = claimsService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>Get the required claims for a permission ticket.</summary>
    [HttpGet]
    public async Task<IActionResult> GetRequiredClaims([FromQuery] string ticket, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(ticket))
            return BadRequest(new { error = "invalid_request", error_description = "The 'ticket' parameter is required." });

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        IReadOnlyList<string> required = await _claimsService.GetRequiredClaimsAsync(tenantId, ticket, ct);

        return Ok(new { ticket, required_claims = required });
    }

    /// <summary>Submit collected claims for a permission ticket.</summary>
    [HttpPost]
    public async Task<IActionResult> SubmitClaims([FromBody] UmaClaimsSubmission submission, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(submission.Ticket))
            return BadRequest(new { error = "invalid_request", error_description = "The 'ticket' parameter is required." });

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        string updatedTicket = await _claimsService.CompleteClaimsGatheringAsync(
            tenantId, submission.Ticket, submission.Claims, ct);

        return Ok(new { ticket = updatedTicket });
    }
}

/// <summary>Claims submission body.</summary>
public sealed record UmaClaimsSubmission(
    string Ticket,
    Dictionary<string, string> Claims);
