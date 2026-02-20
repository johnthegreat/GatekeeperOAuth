using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Crypto;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// EF Core-backed authorization code store.
/// Codes are stored as SHA-256 hashes; plaintext returned on creation only.
/// </summary>
public sealed class AuthorizationCodeStore : IAuthorizationCodeStore
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<AuthorizationCodeStore> _logger;

    public AuthorizationCodeStore(GatekeeperDbContext db, ILogger<AuthorizationCodeStore> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<string> CreateAsync(AuthorizationCode code, CancellationToken ct)
    {
        byte[] randomBytes = RandomNumberGenerator.GetBytes(32);
        string plaintext = Base64UrlHelper.Encode(randomBytes);
        string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(plaintext)));

        code.Id = Guid.NewGuid();
        code.CodeHash = hash;
        code.CreatedAt = DateTimeOffset.UtcNow;

        _db.AuthorizationCodes.Add(code);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created authorization code for client {ClientId}, user {UserId}",
            code.ClientId, code.UserId);

        return plaintext;
    }

    /// <inheritdoc />
    public async Task<AuthorizationCode?> GetByCodeHashAsync(string codeHash, CancellationToken ct)
    {
        return await _db.AuthorizationCodes
            .Include(c => c.Client)
                .ThenInclude(c => c.RedirectUris)
            .Include(c => c.User)
            .FirstOrDefaultAsync(c => c.CodeHash == codeHash, ct);
    }

    /// <inheritdoc />
    public async Task<bool> ConsumeAsync(string codeHash, CancellationToken ct)
    {
        var codes = await _db.AuthorizationCodes
            .Where(c => c.CodeHash == codeHash
                && c.ConsumedAt == null
                && c.ExpiresAt > DateTimeOffset.UtcNow)
            .ToListAsync(ct);

        foreach (var code in codes)
            code.ConsumedAt = DateTimeOffset.UtcNow;

        int updated = await _db.SaveChangesAsync(ct);

        return updated > 0;
    }

    /// <inheritdoc />
    public async Task<int> RemoveExpiredAsync(CancellationToken ct)
    {
        var expired = await _db.AuthorizationCodes
            .Where(c => c.ExpiresAt < DateTimeOffset.UtcNow)
            .ToListAsync(ct);

        _db.AuthorizationCodes.RemoveRange(expired);
        await _db.SaveChangesAsync(ct);
        int deleted = expired.Count;

        if (deleted > 0)
            _logger.LogInformation("Removed {Count} expired authorization codes", deleted);

        return deleted;
    }
}
