using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Adapter for federating with external identity providers.
/// Each protocol (OIDC, SAML, LDAP) has a concrete implementation.
/// </summary>
public interface IExternalIdpAdapter
{
    /// <summary>
    /// Protocol this adapter handles (e.g. "oidc", "saml", "ldap").
    /// </summary>
    string ProtocolType { get; }

    /// <summary>
    /// Builds the authorization URL to redirect the user to the external IdP.
    /// </summary>
    Task<string> GetAuthorizationUrlAsync(
        IdentityProvider provider,
        string state,
        string redirectUri,
        CancellationToken ct);

    /// <summary>
    /// Handles the callback from the external IdP and extracts user identity.
    /// </summary>
    Task<ExternalAuthResult> HandleCallbackAsync(
        IdentityProvider provider,
        IDictionary<string, string> parameters,
        CancellationToken ct);
}
