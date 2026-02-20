using System.Security.Cryptography;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Crypto;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Persistence;

/// <summary>
/// EF Core-backed Pushed Authorization Request store (RFC 9126).
/// PARs are short-lived (60-90 seconds) and single-use.
/// </summary>
public sealed class PushedAuthorizationRequestStore : IPushedAuthorizationRequestStore
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<PushedAuthorizationRequestStore> _logger;

    public PushedAuthorizationRequestStore(
        GatekeeperDbContext db,
        ILogger<PushedAuthorizationRequestStore> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<string> CreateAsync(PushedAuthorizationRequest par, CancellationToken ct)
    {
        // Generate request_uri (RFC 9126 §2.2 — must start with "urn:ietf:params:oauth:request_uri:")
        byte[] randomBytes = RandomNumberGenerator.GetBytes(32);
        string urlencodedToken = Base64UrlHelper.Encode(randomBytes);
        string requestUri = $"urn:ietf:params:oauth:request_uri:{urlencodedToken}";

        par.Id = Guid.NewGuid();
        par.RequestUri = requestUri;
        par.CreatedAt = DateTimeOffset.UtcNow;

        _db.PushedAuthorizationRequests.Add(par);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created PAR for client {ClientId}, expires {ExpiresAt}",
            par.ClientId, par.ExpiresAt);

        return requestUri;
    }

    /// <inheritdoc />
    public async Task<PushedAuthorizationRequest?> GetByRequestUriAsync(string requestUri, CancellationToken ct)
    {
        return await _db.PushedAuthorizationRequests
            .Include(par => par.Client)
                .ThenInclude(c => c.RedirectUris)
            .FirstOrDefaultAsync(par => par.RequestUri == requestUri, ct);
    }

    /// <inheritdoc />
    public async Task<bool> ConsumeAsync(string requestUri, CancellationToken ct)
    {
        var pars = await _db.PushedAuthorizationRequests
            .Where(par => par.RequestUri == requestUri
                && par.ConsumedAt == null
                && par.ExpiresAt > DateTimeOffset.UtcNow)
            .ToListAsync(ct);

        if (!pars.Any())
            return false;

        // Mark all matching PARs as consumed (should only be one)
        foreach (var par in pars)
        {
            par.ConsumedAt = DateTimeOffset.UtcNow;
        }

        await _db.SaveChangesAsync(ct);
        return true;
    }

    /// <inheritdoc />
    public async Task<int> RemoveExpiredAsync(CancellationToken ct)
    {
        var expired = await _db.PushedAuthorizationRequests
            .Where(par => par.ExpiresAt < DateTimeOffset.UtcNow)
            .ToListAsync(ct);

        _db.PushedAuthorizationRequests.RemoveRange(expired);
        await _db.SaveChangesAsync(ct);
        int deleted = expired.Count;

        if (deleted > 0)
            _logger.LogInformation("Removed {Count} expired PARs", deleted);

        return deleted;
    }
}
