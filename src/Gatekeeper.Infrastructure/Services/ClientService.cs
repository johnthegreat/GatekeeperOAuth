using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Client management service — CRUD and credential validation.
/// </summary>
public sealed class ClientService : IClientService
{
    private readonly GatekeeperDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ILogger<ClientService> _logger;

    public ClientService(
        GatekeeperDbContext db,
        IPasswordHasher passwordHasher,
        ILogger<ClientService> logger)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<Client?> FindByClientIdAsync(string clientId, CancellationToken ct)
    {
        return await _db.Clients
            .Include(c => c.Scopes).ThenInclude(cs => cs.Scope)
            .Include(c => c.RedirectUris)
            .FirstOrDefaultAsync(c => c.ClientId == clientId, ct);
    }

    /// <inheritdoc />
    public async Task<Client?> FindByIdAsync(Guid id, CancellationToken ct)
    {
        return await _db.Clients
            .Include(c => c.Scopes).ThenInclude(cs => cs.Scope)
            .Include(c => c.RedirectUris)
            .FirstOrDefaultAsync(c => c.Id == id, ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Client>> ListAsync(
        Guid tenantId, int page, int pageSize, CancellationToken ct)
    {
        return await _db.Clients
            .Where(c => c.TenantId == tenantId)
            .OrderBy(c => c.ClientName)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Include(c => c.Scopes).ThenInclude(cs => cs.Scope)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<Client> CreateAsync(Client client, CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        client.Id = Guid.NewGuid();
        client.CreatedAt = now;
        client.UpdatedAt = now;

        _db.Clients.Add(client);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Created client {ClientId} ({ClientName})",
            client.ClientId, client.ClientName);

        return client;
    }

    /// <inheritdoc />
    public async Task<Client> UpdateAsync(Client client, CancellationToken ct)
    {
        client.UpdatedAt = DateTimeOffset.UtcNow;
        _db.Clients.Update(client);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated client {ClientId}", client.ClientId);
        return client;
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        Client? client = await _db.Clients.FindAsync([id], ct);
        if (client is null)
            return;

        _db.Clients.Remove(client);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted client {ClientId}", client.ClientId);
    }

    /// <inheritdoc />
    public async Task<bool> ValidateClientSecretAsync(
        string clientId, string secret, CancellationToken ct)
    {
        Client? client = await _db.Clients
            .Include(c => c.Secrets)
            .FirstOrDefaultAsync(c => c.ClientId == clientId && c.IsActive, ct);

        if (client is null)
            return false;

        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (ClientSecret storedSecret in client.Secrets)
        {
            if (!storedSecret.IsActive)
                continue;
            if (storedSecret.ExpiresAt.HasValue && storedSecret.ExpiresAt.Value < now)
                continue;
            if (_passwordHasher.VerifyPassword(secret, storedSecret.HashedValue))
                return true;
        }

        return false;
    }
}
