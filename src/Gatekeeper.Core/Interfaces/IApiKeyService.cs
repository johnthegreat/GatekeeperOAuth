using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for managing API keys for programmatic access.
/// </summary>
public interface IApiKeyService
{
    /// <summary>Finds an API key by its unique identifier.</summary>
    Task<ApiKey?> FindByIdAsync(Guid id, CancellationToken ct);

    /// <summary>Lists API keys for a tenant with pagination.</summary>
    Task<IReadOnlyList<ApiKey>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct);

    /// <summary>Creates a new API key. Returns the key with the plaintext value (shown once).</summary>
    Task<(ApiKey ApiKey, string PlaintextKey)> CreateAsync(ApiKey apiKey, CancellationToken ct);

    /// <summary>Revokes an API key by its identifier.</summary>
    Task RevokeAsync(Guid id, CancellationToken ct);

    /// <summary>Validates an API key and returns the associated key record if valid.</summary>
    Task<ApiKey?> ValidateAsync(string plaintextKey, CancellationToken ct);

    /// <summary>Records a usage timestamp for an API key.</summary>
    Task RecordUsageAsync(Guid id, CancellationToken ct);
}
