using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Handles the client_credentials grant type (RFC 6749 §4.4).
/// Issues an access token with the client_id as subject.
/// Only available to confidential/service clients.
/// </summary>
public sealed class ClientCredentialsGrantHandler : IGrantHandler
{
    private readonly ITokenService _tokenService;
    private readonly IOpaqueTokenService _opaqueTokenService;
    private readonly ILogger<ClientCredentialsGrantHandler> _logger;

    /// <inheritdoc />
    public string GrantType => "client_credentials";

    public ClientCredentialsGrantHandler(
        ITokenService tokenService,
        IOpaqueTokenService opaqueTokenService,
        ILogger<ClientCredentialsGrantHandler> logger)
    {
        _tokenService = tokenService;
        _opaqueTokenService = opaqueTokenService;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<GrantResult> HandleAsync(GrantRequest request, CancellationToken ct)
    {
        // Verify the client is authorized for this grant type.
        if (!request.ClientInfo.AllowedGrantTypes.Contains(GrantType))
        {
            _logger.LogInformation(
                "Client {ClientId} not authorized for grant type {GrantType}",
                request.ClientId, GrantType);

            return new GrantResult(
                false,
                Error: "unauthorized_client",
                ErrorDescription: "Client is not authorized for client_credentials grant type.");
        }

        // Verify the client is confidential or service type.
        if (request.ClientInfo.ClientType == Core.Constants.ClientType.Public)
        {
            _logger.LogInformation(
                "Public client {ClientId} attempted client_credentials grant",
                request.ClientId);

            return new GrantResult(
                false,
                Error: "unauthorized_client",
                ErrorDescription: "Public clients cannot use the client_credentials grant type.");
        }

        // Determine granted scopes: intersection of requested and allowed.
        IReadOnlyList<string> grantedScopes;
        if (request.Scopes.Count > 0)
        {
            var invalid = request.Scopes
                .Where(s => !request.ClientInfo.AllowedScopes.Contains(s))
                .ToList();

            if (invalid.Count > 0)
            {
                _logger.LogInformation(
                    "Client {ClientId} requested invalid scopes: {Scopes}",
                    request.ClientId, string.Join(", ", invalid));

                return new GrantResult(
                    false,
                    Error: "invalid_scope",
                    ErrorDescription: $"Client is not authorized for scope(s): {string.Join(", ", invalid)}");
            }

            grantedScopes = request.Scopes;
        }
        else
        {
            // No scopes requested — grant all allowed scopes.
            grantedScopes = request.ClientInfo.AllowedScopes;
        }

        int lifetime = request.ClientInfo.AccessTokenLifetimeSeconds;

        // Build additional claims for DPoP binding (RFC 9449 §6.1).
        IReadOnlyDictionary<string, object>? additionalClaims = DPoPClaimsHelper.BuildCnfClaims(request.DPoPJkt);

        // For client_credentials, the subject is the client_id itself (no user)
        string accessToken = request.ClientInfo.AccessTokenFormat == Core.Constants.AccessTokenFormat.Opaque
            ? await _opaqueTokenService.CreateTokenAsync(
                clientId: request.ClientInfo.ClientId,
                userId: null, // client_credentials has no user
                scopes: grantedScopes,
                lifetimeSeconds: lifetime,
                ct)
            : await _tokenService.CreateAccessTokenAsync(
                subject: request.ClientInfo.OAuthClientId,
                clientId: request.ClientInfo.OAuthClientId,
                scopes: grantedScopes,
                additionalClaims: additionalClaims,
                lifetimeSeconds: lifetime,
                ct);

        _logger.LogInformation(
            "Issued client_credentials token for {ClientId} with scopes [{Scopes}]",
            request.ClientId, string.Join(" ", grantedScopes));

        return new GrantResult(
            Success: true,
            AccessToken: accessToken,
            TokenType: "Bearer",
            ExpiresIn: lifetime,
            Scope: string.Join(" ", grantedScopes));
    }
}
