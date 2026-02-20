using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Identity provider management service — CRUD operations.
/// </summary>
public sealed class IdentityProviderService : IIdentityProviderService
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<IdentityProviderService> _logger;

    public IdentityProviderService(
        GatekeeperDbContext db,
        ILogger<IdentityProviderService> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<IdentityProvider?> FindByIdAsync(Guid id, CancellationToken ct)
    {
        return await _db.IdentityProviders.FindAsync([id], ct);
    }

    /// <inheritdoc />
    public async Task<IdentityProvider?> FindByNameAsync(string name, CancellationToken ct)
    {
        return await _db.IdentityProviders
            .FirstOrDefaultAsync(p => p.Name == name, ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<IdentityProvider>> ListAsync(
        Guid tenantId, CancellationToken ct)
    {
        return await _db.IdentityProviders
            .Where(p => p.TenantId == tenantId)
            .OrderBy(p => p.Name)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<IdentityProvider> CreateAsync(
        IdentityProvider provider, CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        provider.Id = Guid.NewGuid();
        provider.CreatedAt = now;
        provider.UpdatedAt = now;

        _db.IdentityProviders.Add(provider);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Created identity provider {Name} ({Type})",
            provider.Name, provider.ProviderType);

        return provider;
    }

    /// <inheritdoc />
    public async Task<IdentityProvider> UpdateAsync(
        IdentityProvider provider, CancellationToken ct)
    {
        provider.UpdatedAt = DateTimeOffset.UtcNow;
        _db.IdentityProviders.Update(provider);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated identity provider {Name}", provider.Name);
        return provider;
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        IdentityProvider? provider = await _db.IdentityProviders.FindAsync([id], ct);
        if (provider is null)
            return;

        _db.IdentityProviders.Remove(provider);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted identity provider {Name}", provider.Name);
    }
}
