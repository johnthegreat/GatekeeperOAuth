using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages UMA 2.0 permission tickets and RPT (Requesting Party Token) issuance.
/// </summary>
public interface IUmaPermissionService
{
    /// <summary>Creates a permission ticket for the given resource and requested scopes.</summary>
    Task<UmaPermissionTicket> CreateTicketAsync(Guid tenantId, Guid resourceId, Guid clientId,
        string scopes, CancellationToken ct);

    /// <summary>Resolves a permission ticket by its opaque ticket string.</summary>
    Task<UmaPermissionTicket?> ResolveTicketAsync(Guid tenantId, string ticket, CancellationToken ct);

    /// <summary>Marks a permission ticket as consumed after RPT issuance.</summary>
    Task ConsumeTicketAsync(Guid ticketId, CancellationToken ct);

    /// <summary>Evaluates policies for a ticket and determines granted permissions.</summary>
    Task<UmaPolicyEvaluationResult> EvaluatePoliciesAsync(Guid tenantId, UmaPermissionTicket ticket,
        string? claimantSub, IDictionary<string, string>? claimantClaims, CancellationToken ct);
}

/// <summary>
/// Result of evaluating UMA policies for a permission ticket.
/// </summary>
public sealed record UmaPolicyEvaluationResult(
    bool IsGranted,
    IReadOnlyList<string> GrantedScopes,
    bool RequiresClaimsGathering,
    string? ClaimsRedirectUri);
