using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Identity provider management service — CRUD operations.
/// </summary>
public interface IIdentityProviderService
{
    /// <summary>Finds an identity provider by internal ID.</summary>
    Task<IdentityProvider?> FindByIdAsync(Guid id, CancellationToken ct);

    /// <summary>Finds an identity provider by name.</summary>
    Task<IdentityProvider?> FindByNameAsync(string name, CancellationToken ct);

    /// <summary>Lists all identity providers for a tenant.</summary>
    Task<IReadOnlyList<IdentityProvider>> ListAsync(Guid tenantId, CancellationToken ct);

    /// <summary>Creates a new identity provider configuration.</summary>
    Task<IdentityProvider> CreateAsync(IdentityProvider provider, CancellationToken ct);

    /// <summary>Updates an existing identity provider.</summary>
    Task<IdentityProvider> UpdateAsync(IdentityProvider provider, CancellationToken ct);

    /// <summary>Deletes an identity provider by ID.</summary>
    Task DeleteAsync(Guid id, CancellationToken ct);
}
