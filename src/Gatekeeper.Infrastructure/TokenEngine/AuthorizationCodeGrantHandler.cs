using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Crypto;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Handles the authorization_code grant type (RFC 6749 §4.1).
/// Supports PKCE (RFC 7636), ID token issuance (OIDC Core §3.1.3),
/// and optional refresh token issuance.
/// </summary>
public sealed class AuthorizationCodeGrantHandler : IGrantHandler
{
    private readonly IAuthorizationCodeStore _codeStore;
    private readonly IRefreshTokenStore _refreshTokenStore;
    private readonly ITokenService _tokenService;
    private readonly IOpaqueTokenService _opaqueTokenService;
    private readonly IScopeClaimMapper _scopeClaimMapper;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<AuthorizationCodeGrantHandler> _logger;

    /// <inheritdoc />
    public string GrantType => "authorization_code";

    public AuthorizationCodeGrantHandler(
        IAuthorizationCodeStore codeStore,
        IRefreshTokenStore refreshTokenStore,
        ITokenService tokenService,
        IOpaqueTokenService opaqueTokenService,
        IScopeClaimMapper scopeClaimMapper,
        IEventPublisher eventPublisher,
        ILogger<AuthorizationCodeGrantHandler> logger)
    {
        _codeStore = codeStore;
        _refreshTokenStore = refreshTokenStore;
        _tokenService = tokenService;
        _opaqueTokenService = opaqueTokenService;
        _scopeClaimMapper = scopeClaimMapper;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<GrantResult> HandleAsync(GrantRequest request, CancellationToken ct)
    {
        // Verify client is authorized for this grant type
        if (!request.ClientInfo.AllowedGrantTypes.Contains(GrantType))
        {
            return new GrantResult(false,
                Error: "unauthorized_client",
                ErrorDescription: "Client is not authorized for authorization_code grant type.");
        }

        // Extract parameters
        if (!request.Parameters.TryGetValue("code", out string? code) || string.IsNullOrWhiteSpace(code))
        {
            return new GrantResult(false,
                Error: "invalid_request",
                ErrorDescription: "code is required.");
        }

        request.Parameters.TryGetValue("redirect_uri", out string? redirectUri);
        request.Parameters.TryGetValue("code_verifier", out string? codeVerifier);

        // Hash the code and look up
        string codeHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(code)));
        AuthorizationCode? authCode = await _codeStore.GetByCodeHashAsync(codeHash, ct);

        if (authCode is null)
        {
            return new GrantResult(false,
                Error: "invalid_grant",
                ErrorDescription: "Authorization code not found.");
        }

        // Validate: not expired
        if (authCode.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return new GrantResult(false,
                Error: "invalid_grant",
                ErrorDescription: "Authorization code has expired.");
        }

        // Validate: not already consumed
        if (authCode.ConsumedAt.HasValue)
        {
            _logger.LogWarning("Authorization code reuse detected for client {ClientId}", request.ClientId);
            return new GrantResult(false,
                Error: "invalid_grant",
                ErrorDescription: "Authorization code has already been used.");
        }

        // Validate: client matches
        if (authCode.Client.ClientId != request.ClientId)
        {
            return new GrantResult(false,
                Error: "invalid_grant",
                ErrorDescription: "Authorization code was issued to a different client.");
        }

        // Validate: redirect_uri matches stored value (OAuth 2.1: always required if used during authorization)
        if (!string.IsNullOrEmpty(authCode.RedirectUri))
        {
            if (string.IsNullOrWhiteSpace(redirectUri))
            {
                return new GrantResult(false,
                    Error: "invalid_request",
                    ErrorDescription: "redirect_uri is required (OAuth 2.1 compliance).");
            }

            if (!string.Equals(redirectUri, authCode.RedirectUri, StringComparison.Ordinal))
            {
                return new GrantResult(false,
                    Error: "invalid_grant",
                    ErrorDescription: "redirect_uri does not match the authorization request.");
            }
        }

        // Consume the code (single-use enforcement)
        bool consumed = await _codeStore.ConsumeAsync(codeHash, ct);
        if (!consumed)
        {
            return new GrantResult(false,
                Error: "invalid_grant",
                ErrorDescription: "Authorization code has already been used or expired.");
        }

        // Verify PKCE
        if (!string.IsNullOrEmpty(authCode.CodeChallenge))
        {
            if (string.IsNullOrEmpty(codeVerifier))
            {
                return new GrantResult(false,
                    Error: "invalid_grant",
                    ErrorDescription: "code_verifier is required.");
            }

            if (!PkceVerifier.Verify(codeVerifier, authCode.CodeChallenge,
                    authCode.CodeChallengeMethod ?? "S256"))
            {
                return new GrantResult(false,
                    Error: "invalid_grant",
                    ErrorDescription: "PKCE verification failed.");
            }
        }

        // Parse scopes from stored code
        IReadOnlyList<string> scopes = authCode.Scopes
            .Split(' ', StringSplitOptions.RemoveEmptyEntries);

        int lifetime = request.ClientInfo.AccessTokenLifetimeSeconds;

        // Build additional claims for DPoP binding (RFC 9449 §6.1).
        IReadOnlyDictionary<string, object>? dpopClaims = DPoPClaimsHelper.BuildCnfClaims(request.DPoPJkt);

        // Create access token (JWT or opaque based on client configuration)
        string accessToken = request.ClientInfo.AccessTokenFormat == AccessTokenFormat.Opaque
            ? await _opaqueTokenService.CreateTokenAsync(
                clientId: authCode.ClientId,
                userId: authCode.UserId,
                scopes: scopes,
                lifetimeSeconds: lifetime,
                ct)
            : await _tokenService.CreateAccessTokenAsync(
                subject: authCode.UserId.ToString(),
                clientId: request.ClientInfo.OAuthClientId,
                scopes: scopes,
                additionalClaims: dpopClaims,
                lifetimeSeconds: lifetime,
                ct);

        // Create ID token if openid scope present
        string? idToken = null;
        if (scopes.Contains("openid"))
        {
            IDictionary<string, object> claimValues =
                await _scopeClaimMapper.GetClaimValuesAsync(authCode.UserId, scopes, ct);

            var additionalClaims = new Dictionary<string, object>(claimValues);

            idToken = await _tokenService.CreateIdTokenAsync(
                subject: authCode.UserId.ToString(),
                clientId: request.ClientInfo.OAuthClientId,
                scopes: scopes,
                nonce: authCode.Nonce,
                accessToken: accessToken,
                authTime: authCode.AuthTime,
                additionalClaims: additionalClaims,
                lifetimeSeconds: lifetime,
                ct);
        }

        // Create refresh token if offline_access granted and client allows it
        string? refreshToken = null;
        if (scopes.Contains("offline_access"))
        {
            // Check client.AllowOfflineAccess via the original Client entity
            if (authCode.Client.AllowOfflineAccess)
            {
                refreshToken = _tokenService.CreateRefreshToken();
                string rtHash = Convert.ToHexString(
                    SHA256.HashData(Encoding.UTF8.GetBytes(refreshToken)));

                int? rtLifetime = authCode.Client.RefreshTokenLifetimeSeconds;
                DateTimeOffset rtExpiry = rtLifetime.HasValue
                    ? DateTimeOffset.UtcNow.AddSeconds(rtLifetime.Value)
                    : DateTimeOffset.UtcNow.AddHours(24);

                var rtEntity = new RefreshToken
                {
                    Id = Guid.NewGuid(),
                    TenantId = authCode.TenantId,
                    TokenHash = rtHash,
                    ClientId = authCode.ClientId,
                    UserId = authCode.UserId,
                    Scopes = authCode.Scopes,
                    FamilyId = Guid.NewGuid().ToString("N"),
                    ExpiresAt = rtExpiry,
                    CreatedAt = DateTimeOffset.UtcNow
                };

                await _refreshTokenStore.CreateAsync(rtEntity, ct);
            }
        }

        // Publish event
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.TokenIssued,
            authCode.TenantId,
            ActorType.User,
            authCode.UserId.ToString(),
            "Token",
            null,
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["grant_type"] = GrantType,
                ["client_id"] = request.ClientId,
                ["scopes"] = authCode.Scopes
            }), ct);

        _logger.LogInformation(
            "Issued authorization_code tokens for user {UserId}, client {ClientId}",
            authCode.UserId, request.ClientId);

        return new GrantResult(
            Success: true,
            AccessToken: accessToken,
            TokenType: "Bearer",
            ExpiresIn: lifetime,
            RefreshToken: refreshToken,
            IdToken: idToken,
            Scope: string.Join(" ", scopes));
    }
}
