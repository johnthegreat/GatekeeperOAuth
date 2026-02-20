using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages UMA 2.0 protected resource registrations.
/// </summary>
public interface IUmaResourceService
{
    /// <summary>Registers a new protected resource.</summary>
    Task<UmaResource> CreateAsync(Guid tenantId, Guid resourceServerId, Guid ownerId,
        string name, string? type, string? iconUri, string? description, string scopes,
        CancellationToken ct);

    /// <summary>Gets a resource by ID.</summary>
    Task<UmaResource?> GetByIdAsync(Guid tenantId, Guid resourceId, CancellationToken ct);

    /// <summary>Lists all resources for a resource server.</summary>
    Task<IReadOnlyList<UmaResource>> ListByResourceServerAsync(Guid tenantId, Guid resourceServerId, CancellationToken ct);

    /// <summary>Lists all resources owned by a user.</summary>
    Task<IReadOnlyList<UmaResource>> ListByOwnerAsync(Guid tenantId, Guid ownerId, CancellationToken ct);

    /// <summary>Updates a resource registration.</summary>
    Task<UmaResource?> UpdateAsync(Guid tenantId, Guid resourceId,
        string name, string? type, string? iconUri, string? description, string scopes,
        CancellationToken ct);

    /// <summary>Deletes a resource registration.</summary>
    Task<bool> DeleteAsync(Guid tenantId, Guid resourceId, CancellationToken ct);
}
