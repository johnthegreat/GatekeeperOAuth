using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Notifications;

/// <summary>
/// Implementation of <see cref="IEmailMagicLinkService"/> that stores SHA-256 hashed
/// magic link tokens in the database with a 15-minute TTL. Plaintext tokens are
/// returned to the caller once and never persisted.
/// </summary>
public sealed class EmailMagicLinkService : IEmailMagicLinkService
{
    private readonly GatekeeperDbContext _db;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<EmailMagicLinkService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="EmailMagicLinkService"/>.
    /// </summary>
    /// <param name="db">The database context.</param>
    /// <param name="tenantProvider">The tenant provider for multi-tenant context.</param>
    /// <param name="logger">The logger instance.</param>
    public EmailMagicLinkService(
        GatekeeperDbContext db,
        ITenantProvider tenantProvider,
        ILogger<EmailMagicLinkService> logger)
    {
        _db = db;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<string> CreateMagicLinkTokenAsync(Guid userId, string email, CancellationToken ct = default)
    {
        byte[] tokenBytes = RandomNumberGenerator.GetBytes(32);
        string tokenPlaintext = Convert.ToHexString(tokenBytes);
        string tokenHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(tokenPlaintext)));

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var magicLinkToken = new MagicLinkToken
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            UserId = userId,
            TokenHash = tokenHash,
            Email = email,
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(15)
        };

        _db.MagicLinkTokens.Add(magicLinkToken);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Magic link token created for user {UserId} with email {Email}",
            userId,
            email);

        return tokenPlaintext;
    }

    /// <inheritdoc />
    public async Task<Guid?> VerifyMagicLinkTokenAsync(string token, CancellationToken ct = default)
    {
        string tokenHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

        MagicLinkToken? magicLinkToken = await _db.MagicLinkTokens
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, ct);

        if (magicLinkToken is null)
        {
            _logger.LogWarning("Magic link verification failed: token not found");
            return null;
        }

        if (magicLinkToken.ConsumedAt.HasValue)
        {
            _logger.LogWarning(
                "Magic link verification failed: token already consumed for user {UserId}",
                magicLinkToken.UserId);
            return null;
        }

        if (magicLinkToken.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            _logger.LogWarning(
                "Magic link verification failed: token expired for user {UserId}",
                magicLinkToken.UserId);
            return null;
        }

        // Constant-time comparison on the hash bytes to prevent timing attacks
        byte[] storedHashBytes = Convert.FromHexString(magicLinkToken.TokenHash);
        byte[] providedHashBytes = Convert.FromHexString(tokenHash);

        if (!CryptographicOperations.FixedTimeEquals(storedHashBytes, providedHashBytes))
        {
            _logger.LogWarning("Magic link verification failed: hash mismatch");
            return null;
        }

        // Mark as consumed (single-use)
        magicLinkToken.ConsumedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Magic link verified successfully for user {UserId}",
            magicLinkToken.UserId);

        return magicLinkToken.UserId;
    }
}
