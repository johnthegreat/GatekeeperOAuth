using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// EF Core-backed refresh token store.
/// Supports rotation chains and reuse detection via family IDs.
/// </summary>
public sealed class RefreshTokenStore : IRefreshTokenStore
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<RefreshTokenStore> _logger;

    public RefreshTokenStore(GatekeeperDbContext db, ILogger<RefreshTokenStore> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task CreateAsync(RefreshToken token, CancellationToken ct)
    {
        _db.RefreshTokens.Add(token);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created refresh token for user {UserId}, family {FamilyId}",
            token.UserId, token.FamilyId);
    }

    /// <inheritdoc />
    public async Task<RefreshToken?> GetByTokenHashAsync(string tokenHash, CancellationToken ct)
    {
        return await _db.RefreshTokens
            .Include(rt => rt.Client)
            .Include(rt => rt.User)
            .FirstOrDefaultAsync(rt => rt.TokenHash == tokenHash, ct);
    }

    /// <inheritdoc />
    public async Task<RefreshToken> RotateAsync(string oldTokenHash, RefreshToken newToken, CancellationToken ct)
    {
        RefreshToken? oldToken = await _db.RefreshTokens
            .FirstOrDefaultAsync(rt => rt.TokenHash == oldTokenHash, ct);

        if (oldToken is not null)
        {
            oldToken.RevokedAt = DateTimeOffset.UtcNow;
            oldToken.ReplacedByTokenHash = newToken.TokenHash;
        }

        newToken.PreviousTokenHash = oldTokenHash;
        _db.RefreshTokens.Add(newToken);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Rotated refresh token, family {FamilyId}", newToken.FamilyId);

        return newToken;
    }

    /// <inheritdoc />
    public async Task RevokeAsync(string tokenHash, CancellationToken ct)
    {
        var tokens = await _db.RefreshTokens
            .Where(rt => rt.TokenHash == tokenHash && rt.RevokedAt == null)
            .ToListAsync(ct);

        foreach (var token in tokens)
            token.RevokedAt = DateTimeOffset.UtcNow;

        int updated = await _db.SaveChangesAsync(ct);

        if (updated > 0)
            _logger.LogInformation("Revoked refresh token");
    }

    /// <inheritdoc />
    public async Task RevokeEntireFamilyAsync(string familyId, CancellationToken ct)
    {
        var tokens = await _db.RefreshTokens
            .Where(rt => rt.FamilyId == familyId && rt.RevokedAt == null)
            .ToListAsync(ct);

        foreach (var token in tokens)
            token.RevokedAt = DateTimeOffset.UtcNow;

        int updated = await _db.SaveChangesAsync(ct);

        _logger.LogWarning("Revoked {Count} tokens in family {FamilyId} (reuse detection)",
            updated, familyId);
    }

    /// <inheritdoc />
    public async Task<int> RemoveExpiredAsync(CancellationToken ct)
    {
        var expired = await _db.RefreshTokens
            .Where(rt => rt.ExpiresAt < DateTimeOffset.UtcNow)
            .ToListAsync(ct);

        _db.RefreshTokens.RemoveRange(expired);
        await _db.SaveChangesAsync(ct);
        int deleted = expired.Count;

        if (deleted > 0)
            _logger.LogInformation("Removed {Count} expired refresh tokens", deleted);

        return deleted;
    }
}
