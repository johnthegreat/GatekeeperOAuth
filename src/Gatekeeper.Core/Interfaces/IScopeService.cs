using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Scope management service — CRUD operations.
/// </summary>
public interface IScopeService
{
    /// <summary>Finds a scope by name.</summary>
    Task<Scope?> FindByNameAsync(string name, CancellationToken ct);

    /// <summary>Finds a scope by internal ID.</summary>
    Task<Scope?> FindByIdAsync(Guid id, CancellationToken ct);

    /// <summary>Lists all scopes for a tenant.</summary>
    Task<IReadOnlyList<Scope>> ListAsync(Guid tenantId, CancellationToken ct);

    /// <summary>Creates a new scope.</summary>
    Task<Scope> CreateAsync(Scope scope, CancellationToken ct);

    /// <summary>Updates an existing scope.</summary>
    Task<Scope> UpdateAsync(Scope scope, CancellationToken ct);

    /// <summary>Deletes a scope by ID.</summary>
    Task DeleteAsync(Guid id, CancellationToken ct);
}
