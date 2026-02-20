using System.Security.Cryptography;
using System.Text;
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
/// Handles the Resource Owner Password Credentials (ROPC) grant (RFC 6749 §4.3).
/// DEPRECATED: OAuth 2.1 removes ROPC grant due to security concerns.
/// Only enabled for legacy first-party client support.
/// </summary>
public sealed class ResourceOwnerPasswordCredentialsGrantHandler : IGrantHandler
{
    private readonly GatekeeperDbContext _db;
    private readonly IUserService _userService;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ITokenService _tokenService;
    private readonly IOpaqueTokenService _opaqueTokenService;
    private readonly IRefreshTokenStore _refreshTokenStore;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly bool _disableRopc;
    private readonly ILogger<ResourceOwnerPasswordCredentialsGrantHandler> _logger;

    /// <inheritdoc />
    public string GrantType => "password";

    public ResourceOwnerPasswordCredentialsGrantHandler(
        GatekeeperDbContext db,
        IUserService userService,
        IPasswordHasher passwordHasher,
        ITokenService tokenService,
        IOpaqueTokenService opaqueTokenService,
        IRefreshTokenStore refreshTokenStore,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        bool disableRopc,
        ILogger<ResourceOwnerPasswordCredentialsGrantHandler> logger)
    {
        _db = db;
        _userService = userService;
        _passwordHasher = passwordHasher;
        _tokenService = tokenService;
        _opaqueTokenService = opaqueTokenService;
        _refreshTokenStore = refreshTokenStore;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _disableRopc = disableRopc;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<GrantResult> HandleAsync(GrantRequest request, CancellationToken ct)
    {
        // OAuth 2.1 security check
        if (_disableRopc)
        {
            _logger.LogWarning(
                "DEPRECATED GRANT USED: Client {ClientId} attempted ROPC grant (disabled by OAuth 2.1 security policy)",
                request.ClientId);

            return new GrantResult(
                false,
                Error: "unsupported_grant_type",
                ErrorDescription: "Resource Owner Password Credentials grant is disabled per OAuth 2.1 security recommendations. Use authorization_code with PKCE instead.");
        }

        // Security warning for enabled legacy grant
        _logger.LogWarning(
            "SECURITY WARNING: Client {ClientId} is using deprecated ROPC grant flow. " +
            "This grant type exposes user credentials to the client and should only be used for first-party applications. " +
            "Migration to authorization_code + PKCE is strongly recommended.",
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
                ErrorDescription: "Client is not authorized for password grant type.");
        }

        // Extract username and password
        if (!request.Parameters.TryGetValue("username", out string? username) || string.IsNullOrWhiteSpace(username))
        {
            return new GrantResult(
                false,
                Error: "invalid_request",
                ErrorDescription: "Missing username parameter.");
        }

        if (!request.Parameters.TryGetValue("password", out string? password) || string.IsNullOrWhiteSpace(password))
        {
            return new GrantResult(
                false,
                Error: "invalid_request",
                ErrorDescription: "Missing password parameter.");
        }

        // Authenticate the user
        User? user = await _db.Users
            .Include(u => u.Credentials)
            .FirstOrDefaultAsync(u => u.Username == username || u.Email == username, ct);

        if (user is null)
        {
            _logger.LogWarning(
                "ROPC authentication failed: User {Username} not found",
                username);

            // Generic error to prevent user enumeration
            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "Invalid username or password.");
        }

        // Check account status
        if (!user.IsActive || user.Status != UserStatus.Active)
        {
            _logger.LogWarning(
                "ROPC authentication failed: User {UserId} account is inactive (Status: {Status})",
                user.Id, user.Status);

            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: user.Status == UserStatus.PendingVerification
                    ? "Email verification required."
                    : "Account is not active.");
        }

        // Check account lockout
        if (user.LockedUntil.HasValue && user.LockedUntil.Value > DateTimeOffset.UtcNow)
        {
            _logger.LogWarning(
                "ROPC authentication failed: User {UserId} account is locked until {LockedUntil}",
                user.Id, user.LockedUntil.Value);

            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "Account is temporarily locked due to failed login attempts.");
        }

        // Verify password
        UserCredential? passwordCredential = user.Credentials
            .FirstOrDefault(c => c.CredentialType == CredentialType.Password && c.IsActive);

        if (passwordCredential is null)
        {
            _logger.LogWarning(
                "ROPC authentication failed: User {UserId} has no active password credential",
                user.Id);

            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "Invalid username or password.");
        }

        bool passwordValid = _passwordHasher.VerifyPassword(password, passwordCredential.HashedValue);

        if (!passwordValid)
        {
            _logger.LogWarning(
                "ROPC authentication failed: Invalid password for user {UserId}",
                user.Id);

            // Increment failed login count
            await _userService.RecordLoginFailureAsync(user.Id, ct);

            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "Invalid username or password.");
        }

        // Reset failed login count on success
        await _userService.RecordLoginSuccessAsync(user.Id, ct);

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
                userId: user.Id,
                scopes: grantedScopes,
                lifetimeSeconds: 300,
                ct);

            expiresIn = 300;
        }
        else
        {
            // Issue JWT access token
            string jwt = await _tokenService.CreateAccessTokenAsync(
                subject: user.Id.ToString(),
                clientId: request.ClientInfo.OAuthClientId,
                scopes: grantedScopes,
                additionalClaims: null,
                lifetimeSeconds: 300,
                ct);

            accessToken = jwt;
            expiresIn = 300; // 5 minutes default
        }

        // Issue refresh token if offline_access scope requested
        string? refreshToken = null;
        if (grantedScopes.Contains("offline_access"))
        {
            refreshToken = _tokenService.CreateRefreshToken();
            string rtHash = Convert.ToHexString(
                SHA256.HashData(Encoding.UTF8.GetBytes(refreshToken)));

            var rtEntity = new RefreshToken
            {
                Id = Guid.NewGuid(),
                TenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty,
                TokenHash = rtHash,
                ClientId = request.ClientInfo.ClientId,
                UserId = user.Id,
                Scopes = string.Join(" ", grantedScopes),
                FamilyId = Guid.NewGuid().ToString("N"),
                ExpiresAt = DateTimeOffset.UtcNow.AddHours(24),
                CreatedAt = DateTimeOffset.UtcNow
            };

            await _refreshTokenStore.CreateAsync(rtEntity, ct);
        }

        // Issue ID token if openid scope requested
        string? idToken = null;
        if (grantedScopes.Contains("openid"))
        {
            idToken = await _tokenService.CreateIdTokenAsync(
                subject: user.Id.ToString(),
                clientId: request.ClientInfo.OAuthClientId,
                scopes: grantedScopes,
                nonce: null,
                accessToken: accessToken,
                authTime: DateTimeOffset.UtcNow,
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
            user.Id.ToString(),
            "User",
            user.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["grant_type"] = GrantType,
                ["client_id"] = request.ClientId,
                ["scopes"] = string.Join(" ", grantedScopes),
                ["deprecated_grant"] = true,
                ["security_risk"] = "high",
                ["username"] = username
            }), ct);

        _logger.LogInformation(
            "Issued ROPC grant tokens for user {UserId} via client {ClientId} (DEPRECATED FLOW)",
            user.Id, request.ClientId);

        return new GrantResult(
            true,
            AccessToken: accessToken,
            TokenType: "Bearer",
            ExpiresIn: expiresIn,
            Scope: string.Join(" ", grantedScopes),
            IdToken: idToken,
            RefreshToken: refreshToken
        );
    }
}
