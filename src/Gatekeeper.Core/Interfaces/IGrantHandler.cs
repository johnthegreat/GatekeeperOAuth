using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Pluggable OAuth grant type handler. Each grant type (client_credentials,
/// authorization_code, token_exchange, etc.) implements this interface.
/// The token endpoint routes to the correct handler by <c>grant_type</c> parameter.
/// </summary>
public interface IGrantHandler
{
    /// <summary>
    /// The grant_type value this handler responds to
    /// (e.g. "client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange").
    /// </summary>
    string GrantType { get; }

    /// <summary>
    /// Processes the grant request and returns a token response or error.
    /// </summary>
    Task<GrantResult> HandleAsync(GrantRequest request, CancellationToken ct);
}
