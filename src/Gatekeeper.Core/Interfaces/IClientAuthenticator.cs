using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Client authentication method (client_secret_basic, client_secret_post, private_key_jwt, etc.).
/// </summary>
public interface IClientAuthenticator
{
    /// <summary>
    /// The authentication method this handles (e.g. "client_secret_basic", "client_secret_post").
    /// </summary>
    string AuthenticationMethod { get; }

    /// <summary>
    /// Attempts to authenticate a client from the request context.
    /// Returns null if this method's credentials are not present.
    /// </summary>
    Task<AuthenticatedClient?> AuthenticateAsync(ClientAuthenticationContext context, CancellationToken ct);
}
