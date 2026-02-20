using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for managing Dynamic Client Registration resources.
/// POST   /api/v1/admin/dcr/initial-access-tokens     — Issue a new IAT
/// GET    /api/v1/admin/dcr/initial-access-tokens     — List IATs
/// DELETE /api/v1/admin/dcr/initial-access-tokens/{id} — Revoke an IAT
/// </summary>
[FeatureGate(FeatureGateKeys.Dcr)]
[ApiController]
[Route("api/v1/admin/dcr/initial-access-tokens")]
public sealed class AdminDcrController : ControllerBase
{
    private readonly GatekeeperDbContext _db;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<AdminDcrController> _logger;

    public AdminDcrController(
        GatekeeperDbContext db,
        ITenantProvider tenantProvider,
        ILogger<AdminDcrController> logger)
    {
        _db = db;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <summary>
    /// Issue a new initial access token for gating DCR registration.
    /// </summary>
    [HttpPost]
    [Consumes("application/json")]
    [Produces("application/json")]
    public async Task<IActionResult> CreateInitialAccessToken(
        [FromBody] CreateInitialAccessTokenRequest request,
        CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId().GetValueOrDefault();

        // Generate a cryptographically random token
        byte[] tokenBytes = RandomNumberGenerator.GetBytes(32);
        string plainToken = Convert.ToBase64String(tokenBytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');

        // Hash for storage
        string hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(plainToken)));

        var iat = new InitialAccessToken
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            HashedValue = hash,
            Description = request.Description,
            MaxUsages = request.MaxUsages,
            UsageCount = 0,
            ExpiresAt = request.ExpiresInSeconds.HasValue
                ? DateTimeOffset.UtcNow.AddSeconds(request.ExpiresInSeconds.Value)
                : null,
            IsRevoked = false,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.InitialAccessTokens.Add(iat);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Issued initial access token {TokenId}", iat.Id);

        return StatusCode(201, new CreateInitialAccessTokenResponse(
            Id: iat.Id,
            Token: plainToken,
            Description: iat.Description,
            MaxUsages: iat.MaxUsages,
            ExpiresAt: iat.ExpiresAt,
            CreatedAt: iat.CreatedAt));
    }

    /// <summary>
    /// List all initial access tokens (metadata only, no plaintext).
    /// </summary>
    [HttpGet]
    [Produces("application/json")]
    public async Task<IActionResult> ListInitialAccessTokens(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId().GetValueOrDefault();

        List<InitialAccessToken> tokens = await _db.InitialAccessTokens
            .Where(t => t.TenantId == tenantId)
            .OrderByDescending(t => t.CreatedAt)
            .ToListAsync(ct);

        var results = tokens.Select(t => new InitialAccessTokenSummary(
            Id: t.Id,
            Description: t.Description,
            MaxUsages: t.MaxUsages,
            UsageCount: t.UsageCount,
            ExpiresAt: t.ExpiresAt,
            IsRevoked: t.IsRevoked,
            CreatedAt: t.CreatedAt
        )).ToList();

        return Ok(results);
    }

    /// <summary>
    /// Revoke an initial access token.
    /// </summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> RevokeInitialAccessToken(Guid id, CancellationToken ct)
    {
        InitialAccessToken? iat = await _db.InitialAccessTokens
            .FirstOrDefaultAsync(t => t.Id == id, ct);

        if (iat is null)
            return NotFound();

        iat.IsRevoked = true;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Revoked initial access token {TokenId}", id);

        return NoContent();
    }
}

public sealed record CreateInitialAccessTokenRequest(
    string? Description = null,
    int? MaxUsages = null,
    int? ExpiresInSeconds = null);

internal sealed record CreateInitialAccessTokenResponse(
    Guid Id,
    string Token,
    string? Description,
    int? MaxUsages,
    DateTimeOffset? ExpiresAt,
    DateTimeOffset CreatedAt);

internal sealed record InitialAccessTokenSummary(
    Guid Id,
    string? Description,
    int? MaxUsages,
    int UsageCount,
    DateTimeOffset? ExpiresAt,
    bool IsRevoked,
    DateTimeOffset CreatedAt);
