using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Handles the JWT Bearer grant type per RFC 7523 §2.1.
/// Grant type: urn:ietf:params:oauth:grant-type:jwt-bearer
/// The client presents a JWT assertion as the authorization grant.
/// The assertion must be signed by the client's registered JWKS.
/// </summary>
public sealed class JwtBearerGrantHandler : IGrantHandler
{
    private readonly GatekeeperDbContext _db;
    private readonly ITokenService _tokenService;
    private readonly IOpaqueTokenService _opaqueTokenService;
    private readonly ITokenRevocationStore _revocationStore;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly string _issuer;
    private readonly ILogger<JwtBearerGrantHandler> _logger;

    /// <inheritdoc />
    public string GrantType => "urn:ietf:params:oauth:grant-type:jwt-bearer";

    public JwtBearerGrantHandler(
        GatekeeperDbContext db,
        ITokenService tokenService,
        IOpaqueTokenService opaqueTokenService,
        ITokenRevocationStore revocationStore,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        IHttpClientFactory httpClientFactory,
        string issuer,
        ILogger<JwtBearerGrantHandler> logger)
    {
        _db = db;
        _tokenService = tokenService;
        _opaqueTokenService = opaqueTokenService;
        _revocationStore = revocationStore;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _httpClientFactory = httpClientFactory;
        _issuer = issuer.TrimEnd('/');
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
                ErrorDescription: "Client is not authorized for urn:ietf:params:oauth:grant-type:jwt-bearer.");
        }

        // RFC 7523 §2.1: The assertion parameter is REQUIRED.
        if (!request.Parameters.TryGetValue("assertion", out string? assertion)
            || string.IsNullOrWhiteSpace(assertion))
        {
            return new GrantResult(
                false,
                Error: "invalid_request",
                ErrorDescription: "The 'assertion' parameter is required for JWT bearer grant.");
        }

        // Parse the JWT without validation to extract claims for routing.
        var handler = new JsonWebTokenHandler();
        JsonWebToken jwt;
        try
        {
            jwt = handler.ReadJsonWebToken(assertion);
        }
        catch (Exception ex)
        {
            _logger.LogInformation("Failed to parse JWT bearer assertion: {Error}", ex.Message);
            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "The assertion is not a valid JWT.");
        }

        // RFC 7523 §3: iss MUST identify the entity that issued the assertion.
        string? jwtIssuer = jwt.Issuer;
        if (string.IsNullOrWhiteSpace(jwtIssuer))
        {
            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "The assertion is missing the 'iss' claim.");
        }

        // RFC 7523 §3: sub MUST identify the subject (resource owner or client).
        string? jwtSubject = jwt.Subject;
        if (string.IsNullOrWhiteSpace(jwtSubject))
        {
            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "The assertion is missing the 'sub' claim.");
        }

        // RFC 7523 §3: jti is REQUIRED for replay detection.
        string? jti = jwt.Id;
        if (string.IsNullOrWhiteSpace(jti))
        {
            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "The assertion is missing the 'jti' claim.");
        }

        // Check for jti replay: if this jti was already used, reject.
        if (await _revocationStore.IsRevokedAsync(jti, ct))
        {
            _logger.LogWarning(
                "JWT bearer assertion jti replay detected: {Jti} from client {ClientId}",
                jti, request.ClientId);

            await PublishFailureEventAsync(request.ClientId, jwtSubject, "jti_replay", ct);

            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "The assertion has already been used (jti replay detected).");
        }

        // Load the client's JWKS for signature validation.
        // The JWT issuer should be the authenticated client's client_id.
        Client? client = await _db.Clients
            .Include(c => c.Scopes)
                .ThenInclude(cs => cs.Scope)
            .Where(c => c.ClientId == request.ClientId && c.IsActive)
            .FirstOrDefaultAsync(ct);

        if (client is null)
        {
            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "Client not found.");
        }

        // Resolve signing keys from JWKS or JWKS URI.
        IList<SecurityKey> signingKeys = await ResolveSigningKeysAsync(client, ct);
        if (signingKeys.Count == 0)
        {
            _logger.LogInformation(
                "Client {ClientId} has no signing keys for JWT bearer assertion validation",
                request.ClientId);

            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "Client has no registered signing keys (JWKS or jwks_uri required).");
        }

        // RFC 7523 §3: aud MUST identify the authorization server.
        // Accept both the issuer URL and the token endpoint URL.
        string tokenEndpoint = $"{_issuer}/connect/token";

        var validationParams = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = jwtIssuer, // The issuer is the client_id or trusted third party

            ValidateAudience = true,
            ValidAudiences = new[] { _issuer, tokenEndpoint },

            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromMinutes(5),

            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = signingKeys,

            ValidTypes = null // No type constraint for JWT bearer assertions
        };

        Microsoft.IdentityModel.Tokens.TokenValidationResult result;
        try
        {
            result = await handler.ValidateTokenAsync(assertion, validationParams);
        }
        catch (Exception ex)
        {
            _logger.LogInformation(
                "JWT bearer assertion validation failed for client {ClientId}: {Error}",
                request.ClientId, ex.Message);

            await PublishFailureEventAsync(request.ClientId, jwtSubject, "validation_error", ct);

            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "The assertion signature or claims validation failed.");
        }

        if (!result.IsValid)
        {
            _logger.LogInformation(
                "JWT bearer assertion invalid for client {ClientId}: {Error}",
                request.ClientId, result.Exception?.Message ?? "Unknown error");

            await PublishFailureEventAsync(request.ClientId, jwtSubject, "invalid_assertion", ct);

            return new GrantResult(
                false,
                Error: "invalid_grant",
                ErrorDescription: "The assertion is invalid or expired.");
        }

        // Mark this jti as used (store in revocation store with the assertion's expiry).
        DateTimeOffset jtiExpiry = jwt.ValidTo != DateTime.MinValue
            ? new DateTimeOffset(jwt.ValidTo, TimeSpan.Zero)
            : DateTimeOffset.UtcNow.AddHours(1);
        await _revocationStore.RevokeAsync(jti, jtiExpiry, ct);

        // Determine the subject for the issued token.
        // If the sub claim matches the client_id, this is a client-only assertion (no user).
        // Otherwise, resolve the user from the sub claim.
        string tokenSubject;
        Guid? userId = null;

        if (jwtSubject == request.ClientId)
        {
            // Client acting on its own behalf — subject is the client_id.
            tokenSubject = request.ClientId;
        }
        else
        {
            // Sub identifies a user — look up by user ID or email.
            User? user = Guid.TryParse(jwtSubject, out Guid parsedUserId)
                ? await _db.Users.FirstOrDefaultAsync(u => u.Id == parsedUserId && u.IsActive, ct)
                : await _db.Users.FirstOrDefaultAsync(u => u.Email == jwtSubject && u.IsActive, ct);

            if (user is null)
            {
                _logger.LogInformation(
                    "JWT bearer assertion subject {Subject} not found for client {ClientId}",
                    jwtSubject, request.ClientId);

                await PublishFailureEventAsync(request.ClientId, jwtSubject, "subject_not_found", ct);

                return new GrantResult(
                    false,
                    Error: "invalid_grant",
                    ErrorDescription: "The assertion subject does not identify a valid user.");
            }

            tokenSubject = user.Id.ToString();
            userId = user.Id;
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

        int lifetime = request.ClientInfo.AccessTokenLifetimeSeconds;

        // Issue the access token.
        string accessToken;
        if (request.ClientInfo.AccessTokenFormat == AccessTokenFormat.Opaque)
        {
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
                subject: tokenSubject,
                clientId: request.ClientInfo.OAuthClientId,
                scopes: grantedScopes,
                additionalClaims: null,
                lifetimeSeconds: lifetime,
                ct);
        }

        _logger.LogInformation(
            "JWT bearer grant issued for client {ClientId}, subject {Subject}, scopes [{Scopes}]",
            request.ClientId, tokenSubject, string.Join(" ", grantedScopes));

        // Publish success event.
        Guid? tenantId = _tenantProvider.GetCurrentTenantId();
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.JwtBearerGrantIssued,
            tenantId,
            userId.HasValue ? ActorType.User : ActorType.Client,
            tokenSubject,
            "Token",
            null,
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["grant_type"] = GrantType,
                ["client_id"] = request.ClientId,
                ["scopes"] = string.Join(" ", grantedScopes),
                ["assertion_issuer"] = jwtIssuer,
                ["assertion_jti"] = jti
            }), ct);

        return new GrantResult(
            Success: true,
            AccessToken: accessToken,
            TokenType: "Bearer",
            ExpiresIn: lifetime,
            Scope: string.Join(" ", grantedScopes));
    }

    /// <summary>
    /// Resolves signing keys from the client's inline JWKS or JWKS URI.
    /// </summary>
    private async Task<IList<SecurityKey>> ResolveSigningKeysAsync(Client client, CancellationToken ct)
    {
        // Try inline JWKS first.
        if (!string.IsNullOrWhiteSpace(client.Jwks))
        {
            try
            {
                var jwks = new JsonWebKeySet(client.Jwks);
                IList<SecurityKey> keys = jwks.GetSigningKeys();
                if (keys.Count > 0)
                    return keys;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(
                    "Client {ClientId} has invalid inline JWKS: {Error}",
                    client.ClientId, ex.Message);
            }
        }

        // Fall back to JWKS URI.
        if (!string.IsNullOrWhiteSpace(client.JwksUri))
        {
            try
            {
                HttpClient httpClient = _httpClientFactory.CreateClient();
                httpClient.Timeout = TimeSpan.FromSeconds(10);

                string jwksJson = await httpClient.GetStringAsync(client.JwksUri, ct);
                var jwks = new JsonWebKeySet(jwksJson);
                return jwks.GetSigningKeys();
            }
            catch (Exception ex)
            {
                _logger.LogWarning(
                    "Failed to fetch JWKS from URI {JwksUri} for client {ClientId}: {Error}",
                    client.JwksUri, client.ClientId, ex.Message);
            }
        }

        return [];
    }

    private async Task PublishFailureEventAsync(
        string clientId, string subject, string reason, CancellationToken ct)
    {
        Guid? tenantId = _tenantProvider.GetCurrentTenantId();
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.JwtBearerGrantFailed,
            tenantId,
            ActorType.Client,
            clientId,
            "Token",
            null,
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["grant_type"] = GrantType,
                ["client_id"] = clientId,
                ["subject"] = subject,
                ["reason"] = reason
            }), ct);
    }
}
