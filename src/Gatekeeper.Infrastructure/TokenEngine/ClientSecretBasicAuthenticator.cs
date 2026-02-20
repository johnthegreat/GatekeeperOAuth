using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Client authentication via HTTP Basic auth (client_secret_basic per RFC 6749 §2.3.1).
/// Authorization header: Basic base64(client_id:client_secret)
/// </summary>
public sealed class ClientSecretBasicAuthenticator : IClientAuthenticator
{
    private readonly GatekeeperDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ILogger<ClientSecretBasicAuthenticator> _logger;

    /// <inheritdoc />
    public string AuthenticationMethod => "client_secret_basic";

    public ClientSecretBasicAuthenticator(
        GatekeeperDbContext db,
        IPasswordHasher passwordHasher,
        ILogger<ClientSecretBasicAuthenticator> logger)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<AuthenticatedClient?> AuthenticateAsync(
        ClientAuthenticationContext context, CancellationToken ct)
    {
        if (!context.Headers.TryGetValue("Authorization", out string? authHeader))
            return null;

        if (!authHeader.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
            return null;

        string encoded = authHeader["Basic ".Length..].Trim();
        string decoded;
        try
        {
            decoded = Encoding.UTF8.GetString(Convert.FromBase64String(encoded));
        }
        catch (FormatException)
        {
            _logger.LogDebug("Invalid Base64 in Basic auth header");
            return null;
        }

        int colonIndex = decoded.IndexOf(':');
        if (colonIndex < 0)
        {
            _logger.LogDebug("Basic auth header missing colon separator");
            return null;
        }

        // URL-decode client_id and client_secret per RFC 6749 §2.3.1.
        string clientId = Uri.UnescapeDataString(decoded[..colonIndex]);
        string clientSecret = Uri.UnescapeDataString(decoded[(colonIndex + 1)..]);

        return await ValidateClientSecretAsync(clientId, clientSecret, ct);
    }

    private async Task<AuthenticatedClient?> ValidateClientSecretAsync(
        string oauthClientId, string clientSecret, CancellationToken ct)
    {
        Client? client = await _db.Clients
            .Include(c => c.Secrets)
            .Include(c => c.Scopes)
                .ThenInclude(cs => cs.Scope)
            .Where(c => c.ClientId == oauthClientId && c.IsActive)
            .FirstOrDefaultAsync(ct);

        if (client is null)
        {
            _logger.LogDebug("Client {ClientId} not found or inactive", oauthClientId);
            return null;
        }

        if (!client.RequireClientSecret)
        {
            _logger.LogDebug("Client {ClientId} does not require a secret", oauthClientId);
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
                "Client {ClientId} secret verification failed (basic auth)",
                oauthClientId);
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
