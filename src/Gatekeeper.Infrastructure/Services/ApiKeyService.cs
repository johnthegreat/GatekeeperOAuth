using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Manages API keys for programmatic access.
/// </summary>
public sealed class ApiKeyService : IApiKeyService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<ApiKeyService> _logger;

    public ApiKeyService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<ApiKeyService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<ApiKey?> FindByIdAsync(Guid id, CancellationToken ct)
    {
        return await _db.ApiKeys.FirstOrDefaultAsync(k => k.Id == id, ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<ApiKey>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct)
    {
        return await _db.ApiKeys
            .Where(k => k.TenantId == tenantId)
            .OrderByDescending(k => k.CreatedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<(ApiKey ApiKey, string PlaintextKey)> CreateAsync(ApiKey apiKey, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        byte[] keyBytes = RandomNumberGenerator.GetBytes(32);
        string plaintextKey = "gk_" + Convert.ToBase64String(keyBytes);

        string keyHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(plaintextKey)));

        apiKey.Id = Guid.NewGuid();
        apiKey.TenantId = tenantId;
        apiKey.KeyHash = keyHash;
        apiKey.KeyPrefix = plaintextKey[..11];
        apiKey.IsActive = true;
        apiKey.CreatedAt = DateTimeOffset.UtcNow;

        _db.ApiKeys.Add(apiKey);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.AdminActionPerformed,
            tenantId,
            ActorType.Admin,
            null,
            "ApiKey",
            apiKey.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["action"] = "created",
                ["name"] = apiKey.Name
            }), ct);

        _logger.LogInformation("Created API key {ApiKeyId} ({Name})", apiKey.Id, apiKey.Name);

        return (apiKey, plaintextKey);
    }

    /// <inheritdoc />
    public async Task RevokeAsync(Guid id, CancellationToken ct)
    {
        ApiKey? key = await _db.ApiKeys.FindAsync([id], ct)
            ?? throw new InvalidOperationException("API key not found.");

        key.IsActive = false;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Revoked API key {ApiKeyId}", id);
    }

    /// <inheritdoc />
    public async Task<ApiKey?> ValidateAsync(string plaintextKey, CancellationToken ct)
    {
        string keyHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(plaintextKey)));

        ApiKey? key = await _db.ApiKeys
            .FirstOrDefaultAsync(k => k.KeyHash == keyHash && k.IsActive, ct);

        if (key is null)
            return null;

        if (key.ExpiresAt.HasValue && key.ExpiresAt.Value <= DateTimeOffset.UtcNow)
            return null;

        return key;
    }

    /// <inheritdoc />
    public async Task RecordUsageAsync(Guid id, CancellationToken ct)
    {
        ApiKey? key = await _db.ApiKeys.FindAsync([id], ct);
        if (key is not null)
        {
            key.LastUsedAt = DateTimeOffset.UtcNow;
            await _db.SaveChangesAsync(ct);
        }
    }
}
