using Gatekeeper.Core.Constants;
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
/// Client authentication via JWT assertion signed with private key (RFC 7523 §2.2).
/// Client sends client_assertion_type and client_assertion as form parameters.
/// The assertion is a JWT signed with a key from the client's registered JWKS or JWKS URI.
/// </summary>
public sealed class PrivateKeyJwtAuthenticator : IClientAuthenticator
{
    private const string JwtBearerAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    private readonly GatekeeperDbContext _db;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly string _issuer;
    private readonly ILogger<PrivateKeyJwtAuthenticator> _logger;

    /// <inheritdoc />
    public string AuthenticationMethod => "private_key_jwt";

    public PrivateKeyJwtAuthenticator(
        GatekeeperDbContext db,
        IHttpClientFactory httpClientFactory,
        string issuer,
        ILogger<PrivateKeyJwtAuthenticator> logger)
    {
        _db = db;
        _httpClientFactory = httpClientFactory;
        _issuer = issuer.TrimEnd('/');
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<AuthenticatedClient?> AuthenticateAsync(
        ClientAuthenticationContext context, CancellationToken ct)
    {
        // Extract client_assertion_type
        if (!context.FormParameters.TryGetValue("client_assertion_type", out string? assertionType))
            return null;

        if (assertionType != JwtBearerAssertionType)
        {
            _logger.LogDebug("Unsupported client_assertion_type: {AssertionType}", assertionType);
            return null;
        }

        // Extract client_assertion
        if (!context.FormParameters.TryGetValue("client_assertion", out string? assertion))
        {
            _logger.LogDebug("client_assertion missing");
            return null;
        }

        if (string.IsNullOrWhiteSpace(assertion))
        {
            _logger.LogDebug("client_assertion is empty");
            return null;
        }

        // Parse the JWT to extract the issuer (client_id) without validating signature yet
        var handler = new JsonWebTokenHandler();
        JsonWebToken jwt;
        try
        {
            jwt = handler.ReadJsonWebToken(assertion);
        }
        catch (Exception ex)
        {
            _logger.LogDebug("Failed to parse client_assertion JWT: {Error}", ex.Message);
            return null;
        }

        // RFC 7523 §3: The issuer (iss) claim MUST contain the client_id
        string? clientId = jwt.Issuer;
        if (string.IsNullOrWhiteSpace(clientId))
        {
            _logger.LogDebug("client_assertion is missing 'iss' claim");
            return null;
        }

        // Load client with JWKS
        Client? client = await _db.Clients
            .Include(c => c.Scopes)
                .ThenInclude(cs => cs.Scope)
            .Where(c => c.ClientId == clientId && c.IsActive)
            .FirstOrDefaultAsync(ct);

        if (client is null)
        {
            _logger.LogDebug("Client {ClientId} not found or inactive", clientId);
            return null;
        }

        // Check that client allows private_key_jwt
        if (string.IsNullOrEmpty(client.AllowedClientAssertionTypes) ||
            !client.AllowedClientAssertionTypes
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Contains(JwtBearerAssertionType))
        {
            _logger.LogDebug(
                "Client {ClientId} does not allow {AssertionType}",
                clientId, JwtBearerAssertionType);
            return null;
        }

        // Resolve signing keys from inline JWKS or JWKS URI (RFC 7523 §2.2)
        IList<SecurityKey> signingKeys = await ResolveSigningKeysAsync(client, ct);
        if (signingKeys.Count == 0)
        {
            _logger.LogDebug(
                "Client {ClientId} has no signing keys (neither JWKS nor jwks_uri produced keys)",
                clientId);
            return null;
        }

        // Validate JWT signature and claims
        // RFC 7523 §3: The audience (aud) MUST be the authorization server's token endpoint
        string tokenEndpoint = $"{_issuer}/connect/token";

        var validationParams = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = clientId, // iss must equal client_id

            ValidateAudience = true,
            ValidAudiences = new[] { tokenEndpoint, _issuer }, // Accept token endpoint or issuer

            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromMinutes(5),

            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = signingKeys,

            // No token type check (typ header is optional for client assertions)
            ValidTypes = null
        };

        Microsoft.IdentityModel.Tokens.TokenValidationResult result;
        try
        {
            result = await handler.ValidateTokenAsync(assertion, validationParams);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(
                "Client {ClientId} JWT assertion validation failed: {Error}",
                clientId, ex.Message);
            return null;
        }

        if (!result.IsValid)
        {
            _logger.LogInformation(
                "Client {ClientId} JWT assertion validation failed: {Error}",
                clientId,
                result.Exception?.Message ?? "Unknown error");
            return null;
        }

        // Authentication successful
        _logger.LogDebug("Client {ClientId} authenticated via private_key_jwt", clientId);

        IReadOnlyList<string> allowedScopes = client.Scopes
            .Where(cs => cs.Scope.IsActive)
            .Select(cs => cs.Scope.Name)
            .ToList();

        IReadOnlyList<string> allowedGrantTypes = client.AllowedGrantTypes
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();

        return new AuthenticatedClient(
            client.Id,
            client.ClientId,
            client.ClientType,
            allowedGrantTypes,
            allowedScopes,
            client.AccessTokenLifetimeSeconds,
            client.AccessTokenFormat);
    }

    /// <summary>
    /// Resolves signing keys from the client's inline JWKS or by fetching from its JWKS URI.
    /// Inline JWKS takes priority; JWKS URI is used as fallback.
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

        // Fall back to JWKS URI (RFC 7591 §2, RFC 7523 §2.2).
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
}
