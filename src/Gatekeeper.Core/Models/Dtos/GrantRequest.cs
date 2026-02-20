namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Request data for OAuth grant handlers.
/// </summary>
/// <param name="GrantType">The OAuth grant type (e.g., "client_credentials").</param>
/// <param name="ClientId">The OAuth client_id string.</param>
/// <param name="Scopes">List of requested scopes.</param>
/// <param name="Parameters">Additional form parameters from the token request.</param>
/// <param name="ClientInfo">Authenticated client information.</param>
/// <param name="DPoPJkt">JWK thumbprint from a validated DPoP proof (RFC 9449). Null when no DPoP proof is present.</param>
public sealed record GrantRequest(
    string GrantType,
    string ClientId,
    IReadOnlyList<string> Scopes,
    IReadOnlyDictionary<string, string> Parameters,
    AuthenticatedClient ClientInfo,
    string? DPoPJkt = null
);
