using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Handles the refresh_token grant type (RFC 6749 §6).
/// Implements token rotation with reuse detection — if a revoked token
/// is presented, the entire family is revoked (security feature).
/// </summary>
public sealed class RefreshTokenGrantHandler : IGrantHandler
{
    private readonly IRefreshTokenStore _refreshTokenStore;
    private readonly ITokenService _tokenService;
    private readonly IOpaqueTokenService _opaqueTokenService;
    private readonly IScopeClaimMapper _scopeClaimMapper;
    private readonly IUserService _userService;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<RefreshTokenGrantHandler> _logger;

    /// <inheritdoc />
    public string GrantType => "refresh_token";

    public RefreshTokenGrantHandler(
        IRefreshTokenStore refreshTokenStore,
        ITokenService tokenService,
        IOpaqueTokenService opaqueTokenService,
        IScopeClaimMapper scopeClaimMapper,
        IUserService userService,
        IEventPublisher eventPublisher,
        ILogger<RefreshTokenGrantHandler> logger)
    {
        _refreshTokenStore = refreshTokenStore;
        _tokenService = tokenService;
        _opaqueTokenService = opaqueTokenService;
        _scopeClaimMapper = scopeClaimMapper;
        _userService = userService;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<GrantResult> HandleAsync(GrantRequest request, CancellationToken ct)
    {
        if (!request.Parameters.TryGetValue("refresh_token", out string? refreshTokenPlaintext)
            || string.IsNullOrWhiteSpace(refreshTokenPlaintext))
        {
            return new GrantResult(false,
                Error: "invalid_request",
                ErrorDescription: "refresh_token is required.");
        }

        // Hash the token and look up
        string tokenHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(refreshTokenPlaintext)));

        RefreshToken? storedToken = await _refreshTokenStore.GetByTokenHashAsync(tokenHash, ct);

        if (storedToken is null)
        {
            return new GrantResult(false,
                Error: "invalid_grant",
                ErrorDescription: "Refresh token not found.");
        }

        // REUSE DETECTION: if token is revoked, revoke entire family
        if (storedToken.RevokedAt.HasValue)
        {
            _logger.LogWarning(
                "Refresh token reuse detected! Family {FamilyId}, client {ClientId}",
                storedToken.FamilyId, request.ClientId);

            await _refreshTokenStore.RevokeEntireFamilyAsync(storedToken.FamilyId, ct);

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.RefreshTokenReused,
                storedToken.TenantId,
                ActorType.System,
                null,
                "RefreshToken",
                storedToken.FamilyId,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object>
                {
                    ["client_id"] = request.ClientId,
                    ["family_id"] = storedToken.FamilyId,
                    ["user_id"] = storedToken.UserId.ToString()
                }), ct);

            return new GrantResult(false,
                Error: "invalid_grant",
                ErrorDescription: "Refresh token has been revoked.");
        }

        // Validate: not expired
        if (storedToken.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return new GrantResult(false,
                Error: "invalid_grant",
                ErrorDescription: "Refresh token has expired.");
        }

        // Validate: client matches
        if (storedToken.Client.ClientId != request.ClientId)
        {
            return new GrantResult(false,
                Error: "invalid_grant",
                ErrorDescription: "Refresh token was issued to a different client.");
        }

        // Validate: user still active
        User? user = await _userService.FindByIdAsync(storedToken.UserId, ct);
        if (user is null || !user.IsActive)
        {
            return new GrantResult(false,
                Error: "invalid_grant",
                ErrorDescription: "User account is no longer active.");
        }

        // Validate scope narrowing: requested scopes must be subset of original
        IReadOnlyList<string> originalScopes = storedToken.Scopes
            .Split(' ', StringSplitOptions.RemoveEmptyEntries);

        IReadOnlyList<string> requestedScopes = request.Scopes.Count > 0
            ? request.Scopes
            : originalScopes;

        var originalScopeSet = originalScopes.ToHashSet();
        var upscopedScopes = requestedScopes
            .Where(s => !originalScopeSet.Contains(s))
            .ToList();

        if (upscopedScopes.Count > 0)
        {
            return new GrantResult(false,
                Error: "invalid_scope",
                ErrorDescription: $"Cannot request scopes not in original grant: {string.Join(", ", upscopedScopes)}");
        }

        int lifetime = request.ClientInfo.AccessTokenLifetimeSeconds;

        // Build additional claims for DPoP binding (RFC 9449 §6.1).
        IReadOnlyDictionary<string, object>? dpopClaims = DPoPClaimsHelper.BuildCnfClaims(request.DPoPJkt);

        // Create new access token (JWT or opaque based on client configuration)
        string accessToken = request.ClientInfo.AccessTokenFormat == AccessTokenFormat.Opaque
            ? await _opaqueTokenService.CreateTokenAsync(
                clientId: request.ClientInfo.ClientId,
                userId: storedToken.UserId,
                scopes: requestedScopes,
                lifetimeSeconds: lifetime,
                ct)
            : await _tokenService.CreateAccessTokenAsync(
                subject: storedToken.UserId.ToString(),
                clientId: request.ClientInfo.OAuthClientId,
                scopes: requestedScopes,
                additionalClaims: dpopClaims,
                lifetimeSeconds: lifetime,
                ct);

        // Create new ID token if openid scope present
        string? idToken = null;
        if (requestedScopes.Contains("openid"))
        {
            IDictionary<string, object> claimValues =
                await _scopeClaimMapper.GetClaimValuesAsync(storedToken.UserId, requestedScopes, ct);

            idToken = await _tokenService.CreateIdTokenAsync(
                subject: storedToken.UserId.ToString(),
                clientId: request.ClientInfo.OAuthClientId,
                scopes: requestedScopes,
                nonce: null,
                accessToken: accessToken,
                authTime: storedToken.CreatedAt,
                additionalClaims: new Dictionary<string, object>(claimValues),
                lifetimeSeconds: lifetime,
                ct);
        }

        // Rotate refresh token
        string newRefreshTokenPlaintext = _tokenService.CreateRefreshToken();
        string newTokenHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(newRefreshTokenPlaintext)));

        var newRefreshToken = new RefreshToken
        {
            Id = Guid.NewGuid(),
            TenantId = storedToken.TenantId,
            TokenHash = newTokenHash,
            ClientId = storedToken.ClientId,
            UserId = storedToken.UserId,
            Scopes = string.Join(" ", requestedScopes),
            FamilyId = storedToken.FamilyId,
            ExpiresAt = storedToken.ExpiresAt, // Same expiry as original family
            CreatedAt = DateTimeOffset.UtcNow
        };

        await _refreshTokenStore.RotateAsync(tokenHash, newRefreshToken, ct);

        // Publish event
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.TokenRefreshed,
            storedToken.TenantId,
            ActorType.User,
            storedToken.UserId.ToString(),
            "Token",
            null,
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["client_id"] = request.ClientId,
                ["family_id"] = storedToken.FamilyId
            }), ct);

        _logger.LogInformation(
            "Refreshed tokens for user {UserId}, client {ClientId}, family {FamilyId}",
            storedToken.UserId, request.ClientId, storedToken.FamilyId);

        return new GrantResult(
            Success: true,
            AccessToken: accessToken,
            TokenType: "Bearer",
            ExpiresIn: lifetime,
            RefreshToken: newRefreshTokenPlaintext,
            IdToken: idToken,
            Scope: string.Join(" ", requestedScopes));
    }
}
