namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Handles UMA 2.0 claims gathering interaction — allows the authorization server
/// to collect additional claims from the requesting party before issuing an RPT.
/// </summary>
public interface IUmaClaimsInteractionService
{
    /// <summary>
    /// Initiates a claims gathering flow. Returns a redirect URI where the
    /// requesting party can provide required claims.
    /// </summary>
    Task<string> InitiateClaimsGatheringAsync(Guid tenantId, string ticket,
        IReadOnlyList<string> requiredClaims, string redirectUri, CancellationToken ct);

    /// <summary>
    /// Completes claims gathering by recording the collected claims
    /// and returning the updated ticket.
    /// </summary>
    Task<string> CompleteClaimsGatheringAsync(Guid tenantId, string ticket,
        IDictionary<string, string> collectedClaims, CancellationToken ct);

    /// <summary>
    /// Gets the required claims for a given permission ticket.
    /// </summary>
    Task<IReadOnlyList<string>> GetRequiredClaimsAsync(Guid tenantId, string ticket, CancellationToken ct);
}
