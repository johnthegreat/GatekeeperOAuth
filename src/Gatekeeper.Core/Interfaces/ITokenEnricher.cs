namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Adds custom claims from external sources to tokens before signing.
/// Phase 3+, interface defined in Phase 1.
/// </summary>
public interface ITokenEnricher
{
    /// <summary>
    /// Returns additional claims to include in the token.
    /// </summary>
    Task<IDictionary<string, object>> EnrichClaimsAsync(
        string subject,
        string clientId,
        IEnumerable<string> scopes,
        CancellationToken ct);
}
