namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Maps OIDC scopes to claim names and resolves claim values for a user.
/// </summary>
public interface IScopeClaimMapper
{
    /// <summary>Gets the set of claim names included by the given scopes.</summary>
    Task<IReadOnlySet<string>> GetClaimsForScopesAsync(IEnumerable<string> scopes, CancellationToken ct);

    /// <summary>Gets claim name→value pairs for a user based on granted scopes.</summary>
    Task<IDictionary<string, object>> GetClaimValuesAsync(Guid userId, IEnumerable<string> scopes, CancellationToken ct);
}
