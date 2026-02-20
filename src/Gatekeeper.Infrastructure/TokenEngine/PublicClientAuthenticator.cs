using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Client authentication for public clients using the "none" method (RFC 6749 §2.1).
/// Public clients send only client_id without a client secret.
/// This authenticator MUST be registered last so that secret-based authenticators
/// have priority for confidential clients.
/// </summary>
public sealed class PublicClientAuthenticator : IClientAuthenticator
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<PublicClientAuthenticator> _logger;

    /// <inheritdoc />
    public string AuthenticationMethod => "none";

    public PublicClientAuthenticator(
        GatekeeperDbContext db,
        ILogger<PublicClientAuthenticator> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<AuthenticatedClient?> AuthenticateAsync(
        ClientAuthenticationContext context, CancellationToken ct)
    {
        if (!context.FormParameters.TryGetValue("client_id", out string? clientId))
            return null;

        // Only handle requests that do NOT include a client secret or Authorization header.
        // If a secret is present, let the secret-based authenticators handle it.
        if (context.FormParameters.ContainsKey("client_secret"))
            return null;

        if (context.Headers.ContainsKey("Authorization"))
            return null;

        // Also skip if a client assertion is present (private_key_jwt / client_secret_jwt).
        if (context.FormParameters.ContainsKey("client_assertion"))
            return null;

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

        // Only authenticate clients that do NOT require a secret (public clients).
        if (client.RequireClientSecret)
        {
            _logger.LogDebug(
                "Client {ClientId} requires a secret; cannot use public client authentication",
                clientId);
            return null;
        }

        IReadOnlyList<string> allowedScopes = client.Scopes
            .Where(cs => cs.Scope.IsActive)
            .Select(cs => cs.Scope.Name)
            .ToList();

        IReadOnlyList<string> allowedGrantTypes = client.AllowedGrantTypes
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();

        _logger.LogDebug("Public client {ClientId} authenticated via 'none' method", clientId);

        return new AuthenticatedClient(
            client.Id,
            client.ClientId,
            client.ClientType,
            allowedGrantTypes,
            allowedScopes,
            client.AccessTokenLifetimeSeconds,
            client.AccessTokenFormat);
    }
}
