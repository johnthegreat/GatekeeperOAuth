using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Handles the token exchange grant type per RFC 8693.
/// Grant type: urn:ietf:params:oauth:grant-type:token-exchange
/// Validates the subject_token and issues a new access token for the requesting client.
/// </summary>
public sealed class TokenExchangeGrantHandler : IGrantHandler
{
    /// <summary>
    /// Standard token type identifiers per RFC 8693 §3.
    /// </summary>
    private static class TokenTypeIdentifiers
    {
        public const string AccessToken = "urn:ietf:params:oauth:token-type:access_token";
        public const string IdToken = "urn:ietf:params:oauth:token-type:id_token";
    }

    private readonly ITokenService _tokenService;
    private readonly IOpaqueTokenService _opaqueTokenService;
    private readonly ILogger<TokenExchangeGrantHandler> _logger;

    /// <inheritdoc />
    public string GrantType => "urn:ietf:params:oauth:grant-type:token-exchange";

    public TokenExchangeGrantHandler(
        ITokenService tokenService,
        IOpaqueTokenService opaqueTokenService,
        ILogger<TokenExchangeGrantHandler> logger)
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
            return new GrantResult(
                false,
                Error: "unauthorized_client",
                ErrorDescription: "Client is not authorized for token exchange grant type.");
        }

        // Required: subject_token and subject_token_type (RFC 8693 §2.1).
        if (!request.Parameters.TryGetValue("subject_token", out string? subjectToken)
            || string.IsNullOrWhiteSpace(subjectToken))
        {
            return new GrantResult(
                false,
                Error: "invalid_request",
                ErrorDescription: "subject_token is required.");
        }

        if (!request.Parameters.TryGetValue("subject_token_type", out string? subjectTokenType)
            || string.IsNullOrWhiteSpace(subjectTokenType))
        {
            return new GrantResult(
                false,
                Error: "invalid_request",
                ErrorDescription: "subject_token_type is required.");
        }

        // Phase 1: Only support access_token as subject_token_type.
        if (subjectTokenType != TokenTypeIdentifiers.AccessToken)
        {
            return new GrantResult(
                false,
                Error: "invalid_request",
                ErrorDescription:
                    $"Unsupported subject_token_type. Supported: {TokenTypeIdentifiers.AccessToken}");
        }

        // Validate the subject token.
        TokenValidationResult subjectValidation =
            await _tokenService.ValidateAccessTokenAsync(subjectToken, ct);

        if (!subjectValidation.IsValid)
        {
            _logger.LogInformation(
                "Token exchange failed: subject_token validation failed for client {ClientId}: {Error}",
                request.ClientId, subjectValidation.Error);

            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "The subject_token is invalid or expired.");
        }

        // Determine granted scopes: intersection of requested and client's allowed.
        IReadOnlyList<string> grantedScopes;
        if (request.Scopes.Count > 0)
        {
            var invalid = request.Scopes
                .Where(s => !request.ClientInfo.AllowedScopes.Contains(s))
                .ToList();

            if (invalid.Count > 0)
            {
                return new GrantResult(
                    false,
                    Error: "invalid_scope",
                    ErrorDescription:
                        $"Client is not authorized for scope(s): {string.Join(", ", invalid)}");
            }

            grantedScopes = request.Scopes;
        }
        else
        {
            grantedScopes = request.ClientInfo.AllowedScopes;
        }

        // Optional: audience restriction (RFC 8693 §2.1).
        // If "audience" parameter is provided, include it in the token.
        request.Parameters.TryGetValue("audience", out string? requestedAudience);

        var additionalClaims = new Dictionary<string, object>();

        // Carry over the original subject from the subject_token.
        string subject = subjectValidation.Subject ?? request.ClientInfo.OAuthClientId;

        // Include act claim per RFC 8693 §4.1 — identifies the acting party.
        additionalClaims["act"] = new Dictionary<string, object>
        {
            ["sub"] = request.ClientInfo.OAuthClientId
        };

        // If the subject token had a client_id different from the exchange client,
        // record the original issuing client.
        if (subjectValidation.ClientId is not null
            && subjectValidation.ClientId != request.ClientInfo.OAuthClientId)
        {
            additionalClaims["original_client_id"] = subjectValidation.ClientId;
        }

        int lifetime = request.ClientInfo.AccessTokenLifetimeSeconds;

        string accessToken;
        if (request.ClientInfo.AccessTokenFormat == Core.Constants.AccessTokenFormat.Opaque)
        {
            // For opaque tokens, try to parse subject as a user ID (Guid)
            Guid? userId = Guid.TryParse(subject, out Guid parsedUserId) ? parsedUserId : null;

            accessToken = await _opaqueTokenService.CreateTokenAsync(
                clientId: request.ClientInfo.ClientId,
                userId: userId,
                scopes: grantedScopes,
                lifetimeSeconds: lifetime,
                ct);
        }
        else
        {
            accessToken = await _tokenService.CreateAccessTokenAsync(
                subject: subject,
                clientId: requestedAudience ?? request.ClientInfo.OAuthClientId,
                scopes: grantedScopes,
                additionalClaims: additionalClaims,
                lifetimeSeconds: lifetime,
                ct);
        }

        _logger.LogInformation(
            "Token exchange succeeded for client {ClientId}, subject {Subject}, scopes [{Scopes}]",
            request.ClientId, subject, string.Join(" ", grantedScopes));

        return new GrantResult(
            Success: true,
            AccessToken: accessToken,
            TokenType: "Bearer",
            ExpiresIn: lifetime,
            Scope: string.Join(" ", grantedScopes));
    }
}
