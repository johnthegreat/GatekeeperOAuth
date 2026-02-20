using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Represents an authenticated OAuth client.
/// </summary>
/// <param name="ClientId">Internal database ID (GUID).</param>
/// <param name="OAuthClientId">The OAuth client_id string.</param>
/// <param name="ClientType">The type of client (public, confidential).</param>
/// <param name="AllowedGrantTypes">List of grant types this client is authorized to use.</param>
/// <param name="AllowedScopes">List of scopes this client is authorized to request.</param>
/// <param name="AccessTokenLifetimeSeconds">Access token lifetime in seconds for this client.</param>
/// <param name="AccessTokenFormat">Format of access tokens issued to this client (JWT or Opaque).</param>
public sealed record AuthenticatedClient(
    Guid ClientId,
    string OAuthClientId,
    ClientType ClientType,
    IReadOnlyList<string> AllowedGrantTypes,
    IReadOnlyList<string> AllowedScopes,
    int AccessTokenLifetimeSeconds,
    AccessTokenFormat AccessTokenFormat
);
