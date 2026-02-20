using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Handles the implicit grant flow (RFC 6749 §4.2).
/// DEPRECATED: OAuth 2.1 removes implicit grant due to security concerns.
/// Only enabled for legacy client support.
/// </summary>
public sealed class ImplicitGrantHandler : IGrantHandler
{
    private readonly GatekeeperDbContext _db;
    private readonly ITokenService _tokenService;
    private readonly IOpaqueTokenService _opaqueTokenService;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly bool _disableImplicitGrant;
    private readonly ILogger<ImplicitGrantHandler> _logger;

    /// <inheritdoc />
    public string GrantType => "implicit";

    public ImplicitGrantHandler(
        GatekeeperDbContext db,
        ITokenService tokenService,
        IOpaqueTokenService opaqueTokenService,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        bool disableImplicitGrant,
        ILogger<ImplicitGrantHandler> logger)
    {
        _db = db;
        _tokenService = tokenService;
        _opaqueTokenService = opaqueTokenService;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _disableImplicitGrant = disableImplicitGrant;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<GrantResult> HandleAsync(GrantRequest request, CancellationToken ct)
    {
        // OAuth 2.1 security check
        if (_disableImplicitGrant)
        {
            _logger.LogWarning(
                "DEPRECATED GRANT USED: Client {ClientId} attempted implicit grant (disabled by OAuth 2.1 security policy)",
                request.ClientId);

            return new GrantResult(
                false,
                Error: "unsupported_grant_type",
                ErrorDescription: "Implicit grant is disabled per OAuth 2.1 security recommendations. Use authorization_code with PKCE instead.");
        }

        // Security warning for enabled legacy grant
        _logger.LogWarning(
            "SECURITY WARNING: Client {ClientId} is using deprecated implicit grant flow. " +
            "This grant type has known security vulnerabilities and should be migrated to authorization_code + PKCE.",
            request.ClientId);

        // Verify the client is authorized for this grant type
        if (!request.ClientInfo.AllowedGrantTypes.Contains(GrantType))
        {
            _logger.LogInformation(
                "Client {ClientId} not authorized for grant type {GrantType}",
                request.ClientId, GrantType);

            return new GrantResult(
                false,
                Error: "unauthorized_client",
                ErrorDescription: "Client is not authorized for implicit grant type.");
        }

        // Implicit grant requires session_id parameter (from authorization endpoint)
        if (!request.Parameters.TryGetValue("session_id", out string? sessionIdStr) ||
            !Guid.TryParse(sessionIdStr, out Guid sessionId))
        {
            return new GrantResult(
                false,
                Error: "invalid_request",
                ErrorDescription: "Missing or invalid session_id parameter.");
        }

        // Load the session
        Session? session = await _db.Sessions
            .Include(s => s.User)
            .FirstOrDefaultAsync(s => s.Id == sessionId, ct);

        if (session is null || !session.IsActive)
        {
            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "Invalid or expired session.");
        }

        // Determine granted scopes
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
                    ErrorDescription: $"Client is not authorized for scope(s): {string.Join(", ", invalid)}");
            }

            grantedScopes = request.Scopes;
        }
        else
        {
            grantedScopes = request.ClientInfo.AllowedScopes;
        }

        // Issue tokens based on client's access token format
        string accessToken;
        int expiresIn;

        if (request.ClientInfo.AccessTokenFormat == AccessTokenFormat.Opaque)
        {
            accessToken = await _opaqueTokenService.CreateTokenAsync(
                clientId: request.ClientInfo.ClientId,
                userId: session.UserId,
                scopes: grantedScopes,
                lifetimeSeconds: 300,
                ct);

            expiresIn = 300;
        }
        else
        {
            // Issue JWT access token
            string jwt = await _tokenService.CreateAccessTokenAsync(
                subject: session.UserId.ToString(),
                clientId: request.ClientInfo.OAuthClientId,
                scopes: grantedScopes,
                additionalClaims: null,
                lifetimeSeconds: 300,
                ct);

            accessToken = jwt;
            expiresIn = 300; // 5 minutes default
        }

        // Implicit grant does NOT issue refresh tokens (security limitation)
        // ID token only if openid scope requested
        string? idToken = null;
        if (grantedScopes.Contains("openid"))
        {
            idToken = await _tokenService.CreateIdTokenAsync(
                subject: session.UserId.ToString(),
                clientId: request.ClientInfo.OAuthClientId,
                scopes: grantedScopes,
                nonce: null,
                accessToken: accessToken,
                authTime: session.AuthenticatedAt,
                additionalClaims: null,
                lifetimeSeconds: 300,
                ct);
        }

        // Publish event
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.TokenIssued,
            _tenantProvider.GetCurrentTenantId(),
            ActorType.User,
            session.UserId.ToString(),
            "Session",
            sessionId.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["grant_type"] = GrantType,
                ["client_id"] = request.ClientId,
                ["scopes"] = string.Join(" ", grantedScopes),
                ["deprecated_grant"] = true,
                ["security_risk"] = "high"
            }), ct);

        _logger.LogInformation(
            "Issued implicit grant tokens for user {UserId} via client {ClientId} (DEPRECATED FLOW)",
            session.UserId, request.ClientId);

        return new GrantResult(
            true,
            AccessToken: accessToken,
            TokenType: "Bearer",
            ExpiresIn: expiresIn,
            Scope: string.Join(" ", grantedScopes),
            IdToken: idToken,
            RefreshToken: null // Implicit grant NEVER issues refresh tokens
        );
    }
}
