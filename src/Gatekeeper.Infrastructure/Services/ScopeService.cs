using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Scope management service — CRUD operations.
/// </summary>
public sealed class ScopeService : IScopeService
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<ScopeService> _logger;

    public ScopeService(GatekeeperDbContext db, ILogger<ScopeService> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<Scope?> FindByNameAsync(string name, CancellationToken ct)
    {
        return await _db.Scopes
            .FirstOrDefaultAsync(s => s.Name == name, ct);
    }

    /// <inheritdoc />
    public async Task<Scope?> FindByIdAsync(Guid id, CancellationToken ct)
    {
        return await _db.Scopes.FindAsync([id], ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<Scope>> ListAsync(Guid tenantId, CancellationToken ct)
    {
        return await _db.Scopes
            .Where(s => s.TenantId == tenantId)
            .OrderBy(s => s.Name)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<Scope> CreateAsync(Scope scope, CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        scope.Id = Guid.NewGuid();
        scope.CreatedAt = now;
        scope.UpdatedAt = now;

        _db.Scopes.Add(scope);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created scope {ScopeName}", scope.Name);
        return scope;
    }

    /// <inheritdoc />
    public async Task<Scope> UpdateAsync(Scope scope, CancellationToken ct)
    {
        scope.UpdatedAt = DateTimeOffset.UtcNow;
        _db.Scopes.Update(scope);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated scope {ScopeName}", scope.Name);
        return scope;
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        Scope? scope = await _db.Scopes.FindAsync([id], ct);
        if (scope is null)
            return;

        _db.Scopes.Remove(scope);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted scope {ScopeName}", scope.Name);
    }
}
