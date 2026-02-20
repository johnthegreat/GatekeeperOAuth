using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Manages opaque (reference) access tokens.
/// Tokens are random strings prefixed with "ot_" (opaque token).
/// Token metadata is stored in the database and retrieved via introspection.
/// </summary>
public sealed class OpaqueTokenService : IOpaqueTokenService
{
    private readonly GatekeeperDbContext _db;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<OpaqueTokenService> _logger;

    public OpaqueTokenService(
        GatekeeperDbContext db,
        ITenantProvider tenantProvider,
        ILogger<OpaqueTokenService> logger)
    {
        _db = db;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<string> CreateTokenAsync(
        Guid clientId,
        Guid? userId,
        IEnumerable<string> scopes,
        int lifetimeSeconds,
        CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // Generate random token: "ot_" + 32 bytes base64url
        byte[] randomBytes = RandomNumberGenerator.GetBytes(32);
        string token = $"ot_{Convert.ToBase64String(randomBytes)
            .Replace("+", "-")
            .Replace("/", "_")
            .TrimEnd('=')}";

        string tokenHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

        var opaqueToken = new OpaqueToken
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            TokenHash = tokenHash,
            ClientId = clientId,
            UserId = userId,
            Scopes = string.Join(" ", scopes),
            ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(lifetimeSeconds),
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.OpaqueTokens.Add(opaqueToken);
        await _db.SaveChangesAsync(ct);

        _logger.LogDebug(
            "Created opaque token for client {ClientId}, user {UserId}, expires at {ExpiresAt}",
            clientId, userId, opaqueToken.ExpiresAt);

        return token;
    }

    /// <inheritdoc />
    public async Task<OpaqueToken?> IntrospectAsync(string token, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token))
            return null;

        if (!token.StartsWith("ot_", StringComparison.Ordinal))
            return null;

        string tokenHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

        OpaqueToken? opaqueToken = await _db.OpaqueTokens
            .Include(t => t.Client)
            .Include(t => t.User)
            .Where(t => t.TokenHash == tokenHash)
            .FirstOrDefaultAsync(ct);

        if (opaqueToken is null)
        {
            _logger.LogDebug("Opaque token not found");
            return null;
        }

        // Check expiry
        if (opaqueToken.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            _logger.LogDebug("Opaque token expired at {ExpiresAt}", opaqueToken.ExpiresAt);
            return null;
        }

        // Check revocation
        if (opaqueToken.RevokedAt.HasValue)
        {
            _logger.LogDebug("Opaque token revoked at {RevokedAt}", opaqueToken.RevokedAt);
            return null;
        }

        return opaqueToken;
    }

    /// <inheritdoc />
    public async Task<bool> RevokeAsync(string token, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token))
            return false;

        if (!token.StartsWith("ot_", StringComparison.Ordinal))
            return false;

        string tokenHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

        OpaqueToken? opaqueToken = await _db.OpaqueTokens
            .Where(t => t.TokenHash == tokenHash && t.RevokedAt == null)
            .FirstOrDefaultAsync(ct);

        if (opaqueToken is null)
            return false;

        opaqueToken.RevokedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Revoked opaque token for client {ClientId}", opaqueToken.ClientId);
        return true;
    }

    /// <inheritdoc />
    public async Task<int> RevokeAllForUserAsync(Guid clientId, Guid userId, CancellationToken ct)
    {
        // Use entity tracking approach for InMemory EF Core compatibility
        List<OpaqueToken> tokens = await _db.OpaqueTokens
            .Where(t => t.ClientId == clientId && t.UserId == userId && t.RevokedAt == null)
            .ToListAsync(ct);

        if (tokens.Count == 0)
            return 0;

        foreach (OpaqueToken token in tokens)
        {
            token.RevokedAt = DateTimeOffset.UtcNow;
        }

        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Revoked {Count} opaque tokens for client {ClientId}, user {UserId}",
            tokens.Count, clientId, userId);

        return tokens.Count;
    }
}
