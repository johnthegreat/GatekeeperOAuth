using System.Text;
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
/// Client authentication via JWT assertion signed with client_secret (RFC 7523 §2.2).
/// Client sends client_assertion_type and client_assertion as form parameters.
/// The assertion is a JWT signed with HS256 using the client's shared secret.
/// </summary>
public sealed class ClientSecretJwtAuthenticator : IClientAuthenticator
{
    private const string JwtBearerAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    private readonly GatekeeperDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly string _issuer;
    private readonly ILogger<ClientSecretJwtAuthenticator> _logger;

    /// <inheritdoc />
    public string AuthenticationMethod => "client_secret_jwt";

    public ClientSecretJwtAuthenticator(
        GatekeeperDbContext db,
        IPasswordHasher passwordHasher,
        string issuer,
        ILogger<ClientSecretJwtAuthenticator> logger)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _issuer = issuer;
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

        // Load client with secrets
        Client? client = await _db.Clients
            .Include(c => c.Secrets)
            .Include(c => c.Scopes)
                .ThenInclude(cs => cs.Scope)
            .Where(c => c.ClientId == clientId && c.IsActive)
            .FirstOrDefaultAsync(ct);

        if (client is null)
        {
            _logger.LogDebug("Client {ClientId} not found or inactive", clientId);
            return null;
        }

        // Check that client allows client_secret_jwt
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

        // Check that client requires a secret
        if (!client.RequireClientSecret)
        {
            _logger.LogDebug("Client {ClientId} does not require a secret", clientId);
            return null;
        }

        // TODO:PHASE_4 — client_secret_jwt architectural constraint
        //
        // PROBLEM: ClientSecret.HashedValue stores Argon2id hash (one-way).
        // - client_secret_post/basic: client sends secret → we hash → compare hashes ✓
        // - client_secret_jwt: client signs JWT with HMAC(secret) → we need raw secret to verify ✗
        //
        // SOLUTION OPTIONS:
        // 1. Add ClientSecret.EncryptedValue (AES-GCM) for HMAC-compatible storage
        // 2. Add ClientSecret.SecretType enum (Hashed | Encrypted) to track storage method
        // 3. Use KeyEncryptionService to encrypt secrets that need retrieval
        //
        // For Phase 3, we prioritize private_key_jwt (which works perfectly).
        // client_secret_jwt requires storing secrets in retrievable format — defer to Phase 4.

        _logger.LogWarning(
            "Client {ClientId} attempted client_secret_jwt authentication, but this method " +
            "requires encrypted (retrievable) secret storage. Use private_key_jwt instead, " +
            "or add encrypted secret support in Phase 4.",
            clientId);

        return null;
    }
}
