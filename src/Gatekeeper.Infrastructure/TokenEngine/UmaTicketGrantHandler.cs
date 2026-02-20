using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Grant handler for <c>urn:ietf:params:oauth:grant-type:uma-ticket</c>.
/// Exchanges a UMA permission ticket for an RPT (Requesting Party Token).
/// </summary>
public sealed class UmaTicketGrantHandler : IGrantHandler
{
    public string GrantType => "urn:ietf:params:oauth:grant-type:uma-ticket";

    private readonly IUmaPermissionService _permissionService;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<UmaTicketGrantHandler> _logger;

    public UmaTicketGrantHandler(
        IUmaPermissionService permissionService,
        ITenantProvider tenantProvider,
        ILogger<UmaTicketGrantHandler> logger)
    {
        _permissionService = permissionService;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    public async Task<GrantResult> HandleAsync(GrantRequest request, CancellationToken ct)
    {
        string? ticket = request.Parameters.GetValueOrDefault("ticket");
        if (string.IsNullOrEmpty(ticket))
        {
            return new GrantResult(false, Error: "invalid_request", ErrorDescription: "The 'ticket' parameter is required.");
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        UmaPermissionTicket? permTicket = await _permissionService.ResolveTicketAsync(tenantId, ticket, ct);
        if (permTicket is null)
        {
            return new GrantResult(false, Error: "invalid_grant",
                ErrorDescription: "The permission ticket is invalid, expired, or already consumed.");
        }

        // Extract claimant identity from the authenticated client/user
        string? claimantSub = request.Parameters.GetValueOrDefault("claim_token_sub");
        Dictionary<string, string>? claimantClaims = null;
        if (request.Parameters.TryGetValue("claim_token", out string? claimToken))
        {
            try
            {
                claimantClaims = JsonSerializer.Deserialize<Dictionary<string, string>>(claimToken);
            }
            catch
            {
                // Ignore malformed claim tokens
            }
        }

        UmaPolicyEvaluationResult eval = await _permissionService.EvaluatePoliciesAsync(
            tenantId, permTicket, claimantSub, claimantClaims, ct);

        if (eval.RequiresClaimsGathering)
        {
            return new GrantResult(false, Error: "need_info",
                ErrorDescription: eval.ClaimsRedirectUri ?? "Claims gathering required.");
        }

        if (!eval.IsGranted)
        {
            return new GrantResult(false, Error: "request_denied",
                ErrorDescription: "The resource owner has not granted the requested permissions.");
        }

        // Consume the ticket
        await _permissionService.ConsumeTicketAsync(permTicket.Id, ct);

        _logger.LogInformation("UMA RPT issued for ticket {TicketId}, resource {ResourceId}",
            permTicket.Id, permTicket.ResourceId);

        return new GrantResult(
            Success: true,
            AccessToken: $"uma-rpt-{Guid.NewGuid():N}",
            TokenType: "Bearer",
            ExpiresIn: 3600,
            Scope: string.Join(" ", eval.GrantedScopes));
    }
}
