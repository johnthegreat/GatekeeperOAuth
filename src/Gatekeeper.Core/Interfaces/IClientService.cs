using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Client management service — CRUD and credential validation.
/// </summary>
public interface IClientService
{
    /// <summary>Finds a client by its OAuth client_id string.</summary>
    Task<Client?> FindByClientIdAsync(string clientId, CancellationToken ct);

    /// <summary>Finds a client by internal ID.</summary>
    Task<Client?> FindByIdAsync(Guid id, CancellationToken ct);

    /// <summary>Lists clients for a tenant with pagination.</summary>
    Task<IReadOnlyList<Client>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct);

    /// <summary>Creates a new client.</summary>
    Task<Client> CreateAsync(Client client, CancellationToken ct);

    /// <summary>Updates an existing client.</summary>
    Task<Client> UpdateAsync(Client client, CancellationToken ct);

    /// <summary>Deletes a client by internal ID.</summary>
    Task DeleteAsync(Guid id, CancellationToken ct);

    /// <summary>Validates a client secret against stored hashes.</summary>
    Task<bool> ValidateClientSecretAsync(string clientId, string secret, CancellationToken ct);
}
