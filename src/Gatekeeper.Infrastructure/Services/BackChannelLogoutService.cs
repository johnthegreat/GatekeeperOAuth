using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Implements back-channel logout token generation and delivery (RFC 8959).
/// </summary>
public sealed class BackChannelLogoutService : IBackChannelLogoutService
{
    private readonly GatekeeperDbContext _db;
    private readonly IKeyManager _keyManager;
    private readonly IKeyEncryptionService _encryption;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly string _issuer;
    private readonly ILogger<BackChannelLogoutService> _logger;

    public BackChannelLogoutService(
        GatekeeperDbContext db,
        IKeyManager keyManager,
        IKeyEncryptionService encryption,
        IHttpClientFactory httpClientFactory,
        string issuer,
        ILogger<BackChannelLogoutService> logger)
    {
        _db = db;
        _keyManager = keyManager;
        _encryption = encryption;
        _httpClientFactory = httpClientFactory;
        _issuer = issuer;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<string> CreateLogoutTokenAsync(
        Guid userId,
        string? sessionId,
        string clientId,
        CancellationToken ct)
    {
        // Use ES256 for logout tokens (can be configured based on requirements)
        SigningKey signingKey = await _keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.ES256, ct);

        // Decrypt private key and create security key
        byte[] privateKeyBytes = _encryption.Decrypt(signingKey.EncryptedPrivateKey);
        SecurityKey securityKey;

        try
        {
            securityKey = CreateSecurityKey(signingKey.Algorithm, privateKeyBytes);
        }
        finally
        {
            // Clear sensitive bytes from memory
            Array.Clear(privateKeyBytes, 0, privateKeyBytes.Length);
        }

        var claims = new Dictionary<string, object>
        {
            [JwtRegisteredClaimNames.Sub] = userId.ToString(),
            [JwtRegisteredClaimNames.Iat] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            [JwtRegisteredClaimNames.Jti] = Guid.NewGuid().ToString(),
            ["events"] = new Dictionary<string, object>
            {
                ["http://schemas.openid.net/event/backchannel-logout"] = new { }
            }
        };

        // Include sid (session ID) if provided
        if (!string.IsNullOrWhiteSpace(sessionId))
        {
            claims["sid"] = sessionId;
        }

        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Claims = claims,
            Issuer = _issuer,
            Audience = clientId,
            IssuedAt = DateTime.UtcNow,
            // Logout tokens should be short-lived (RFC 8959 recommends a few minutes)
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(
                securityKey,
                GetAlgorithmName(signingKey.Algorithm))
        };

        var tokenHandler = new JsonWebTokenHandler();
        string logoutToken = tokenHandler.CreateToken(tokenDescriptor);

        _logger.LogInformation("Created logout token for user {UserId}, session {SessionId}, client {ClientId}",
            userId, sessionId ?? "none", clientId);

        return logoutToken;
    }

    /// <inheritdoc />
    public async Task DispatchLogoutTokensAsync(string sessionId, CancellationToken ct)
    {
        // Find the session
        Session? session = await _db.Sessions
            .Include(s => s.User)
            .FirstOrDefaultAsync(s => s.SessionToken == sessionId, ct);

        if (session is null)
        {
            _logger.LogWarning("Cannot dispatch logout tokens: session {SessionId} not found", sessionId);
            return;
        }

        // Find all clients with active refresh tokens for this user
        var clientsWithTokens = await _db.RefreshTokens
            .Where(rt => rt.UserId == session.UserId
                && rt.RevokedAt == null
                && rt.ExpiresAt > DateTimeOffset.UtcNow)
            .Include(rt => rt.Client)
            .Select(rt => rt.Client)
            .Distinct()
            .ToListAsync(ct);

        if (!clientsWithTokens.Any())
        {
            _logger.LogInformation("No clients with active tokens found for user {UserId}", session.UserId);
            return;
        }

        var httpClient = _httpClientFactory.CreateClient();
        var tasks = new List<Task>();

        foreach (Client client in clientsWithTokens)
        {
            if (string.IsNullOrWhiteSpace(client.BackChannelLogoutUri))
                continue;

            // Create logout token
            string logoutToken = await CreateLogoutTokenAsync(
                session.UserId,
                client.BackChannelLogoutSessionRequired ? sessionId : null,
                client.ClientId,
                ct);

            // POST logout token to client's back-channel logout URI
            var formContent = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["logout_token"] = logoutToken
            });

            Task dispatchTask = DispatchLogoutTokenAsync(
                httpClient,
                client.BackChannelLogoutUri,
                formContent,
                client.ClientId);

            tasks.Add(dispatchTask);
        }

        // Wait for all dispatches to complete
        await Task.WhenAll(tasks);

        _logger.LogInformation("Dispatched logout tokens to {Count} clients for session {SessionId}",
            tasks.Count, sessionId);
    }

    private async Task DispatchLogoutTokenAsync(
        HttpClient httpClient,
        string logoutUri,
        FormUrlEncodedContent content,
        string clientId)
    {
        try
        {
            HttpResponseMessage response = await httpClient.PostAsync(logoutUri, content);

            if (response.IsSuccessStatusCode)
            {
                _logger.LogInformation("Successfully dispatched logout token to client {ClientId} at {Uri}",
                    clientId, logoutUri);
            }
            else
            {
                _logger.LogWarning(
                    "Failed to dispatch logout token to client {ClientId} at {Uri}: HTTP {StatusCode}",
                    clientId, logoutUri, (int)response.StatusCode);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "Exception dispatching logout token to client {ClientId} at {Uri}",
                clientId, logoutUri);
        }
    }

    private static SecurityKey CreateSecurityKey(SigningAlgorithm algorithm, byte[] privateKeyBytes)
    {
        switch (algorithm)
        {
            case SigningAlgorithm.ES256:
            {
                ECDsa ecdsa = ECDsa.Create();
                ecdsa.ImportPkcs8PrivateKey(privateKeyBytes, out _);
                return new ECDsaSecurityKey(ecdsa);
            }

            case SigningAlgorithm.RS256:
            {
                RSA rsa = RSA.Create();
                rsa.ImportPkcs8PrivateKey(privateKeyBytes, out _);
                return new RsaSecurityKey(rsa);
            }

            default:
                throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm,
                    "Unsupported signing algorithm");
        }
    }

    private static string GetAlgorithmName(SigningAlgorithm algorithm)
    {
        return algorithm switch
        {
            SigningAlgorithm.ES256 => SecurityAlgorithms.EcdsaSha256,
            SigningAlgorithm.RS256 => SecurityAlgorithms.RsaSha256,
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm,
                "Unsupported signing algorithm")
        };
    }
}
