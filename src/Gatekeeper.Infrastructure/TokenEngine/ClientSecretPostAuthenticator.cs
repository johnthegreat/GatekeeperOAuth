using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Client authentication via form-encoded body (client_secret_post per RFC 6749 §2.3.1).
/// Client sends client_id and client_secret as form parameters.
/// </summary>
public sealed class ClientSecretPostAuthenticator : IClientAuthenticator
{
    private readonly GatekeeperDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ILogger<ClientSecretPostAuthenticator> _logger;

    /// <inheritdoc />
    public string AuthenticationMethod => "client_secret_post";

    public ClientSecretPostAuthenticator(
        GatekeeperDbContext db,
        IPasswordHasher passwordHasher,
        ILogger<ClientSecretPostAuthenticator> logger)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<AuthenticatedClient?> AuthenticateAsync(
        ClientAuthenticationContext context, CancellationToken ct)
    {
        if (!context.FormParameters.TryGetValue("client_id", out string? clientId))
            return null;

        if (!context.FormParameters.TryGetValue("client_secret", out string? clientSecret))
            return null;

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

        if (!client.RequireClientSecret)
        {
            _logger.LogDebug("Client {ClientId} does not require a secret", clientId);
            return null;
        }

        // Verify against any active, non-expired secret.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        bool secretValid = false;
        foreach (ClientSecret secret in client.Secrets)
        {
            if (!secret.IsActive)
                continue;
            if (secret.ExpiresAt.HasValue && secret.ExpiresAt.Value < now)
                continue;
            if (_passwordHasher.VerifyPassword(clientSecret, secret.HashedValue))
            {
                secretValid = true;
                break;
            }
        }

        if (!secretValid)
        {
            _logger.LogInformation(
                "Client {ClientId} secret verification failed (post auth)",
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
