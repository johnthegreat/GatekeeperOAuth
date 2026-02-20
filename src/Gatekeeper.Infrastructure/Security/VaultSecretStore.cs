using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Stub <see cref="ISecretStore"/> implementation for HashiCorp Vault HTTP API (KV v2).
/// Shapes the API calls (GET /v1/{mount}/data/{key}, POST, DELETE) but does not execute them.
/// A full implementation requires the HashiCorp.Vault NuGet package or direct HTTP calls.
/// </summary>
public sealed class VaultSecretStore : ISecretStore
{
    private readonly VaultOptions _options;
    private readonly ILogger<VaultSecretStore> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="VaultSecretStore"/>.
    /// </summary>
    /// <param name="options">Vault connection options.</param>
    /// <param name="logger">Logger instance.</param>
    public VaultSecretStore(
        IOptions<VaultOptions> options,
        ILogger<VaultSecretStore> logger)
    {
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Would issue: GET {VaultAddress}/v1/{MountPath}/data/{key}
    /// with X-Vault-Token header.
    /// </remarks>
    public Task<string?> GetSecretAsync(string key, CancellationToken ct = default)
    {
        // Vault KV v2 read: GET /v1/{mount}/data/{key}
        string url = $"{_options.VaultAddress}/v1/{_options.MountPath}/data/{key}";
        _logger.LogDebug("Vault stub: would GET {Url}", url);

        throw new NotImplementedException(
            "Vault integration requires the HashiCorp.Vault NuGet package or direct HTTP implementation. " +
            $"Endpoint: GET {url}");
    }

    /// <inheritdoc />
    /// <remarks>
    /// Would issue: POST {VaultAddress}/v1/{MountPath}/data/{key}
    /// with JSON body: {{ "data": {{ "{key}": "{value}" }} }}
    /// </remarks>
    public Task SetSecretAsync(string key, string value, CancellationToken ct = default)
    {
        // Vault KV v2 write: POST /v1/{mount}/data/{key}
        string url = $"{_options.VaultAddress}/v1/{_options.MountPath}/data/{key}";
        _logger.LogDebug("Vault stub: would POST {Url}", url);

        throw new NotImplementedException(
            "Vault integration requires the HashiCorp.Vault NuGet package or direct HTTP implementation. " +
            $"Endpoint: POST {url}");
    }

    /// <inheritdoc />
    /// <remarks>
    /// Would issue: DELETE {VaultAddress}/v1/{MountPath}/metadata/{key}
    /// to permanently remove all versions.
    /// </remarks>
    public Task DeleteSecretAsync(string key, CancellationToken ct = default)
    {
        // Vault KV v2 delete metadata: DELETE /v1/{mount}/metadata/{key}
        string url = $"{_options.VaultAddress}/v1/{_options.MountPath}/metadata/{key}";
        _logger.LogDebug("Vault stub: would DELETE {Url}", url);

        throw new NotImplementedException(
            "Vault integration requires the HashiCorp.Vault NuGet package or direct HTTP implementation. " +
            $"Endpoint: DELETE {url}");
    }

    /// <inheritdoc />
    /// <remarks>
    /// Would issue: GET {VaultAddress}/v1/{MountPath}/data/{key}
    /// and check if the response status is 200 vs 404.
    /// </remarks>
    public Task<bool> ExistsAsync(string key, CancellationToken ct = default)
    {
        // Vault KV v2 read to check existence: GET /v1/{mount}/data/{key}
        string url = $"{_options.VaultAddress}/v1/{_options.MountPath}/data/{key}";
        _logger.LogDebug("Vault stub: would GET {Url} (existence check)", url);

        throw new NotImplementedException(
            "Vault integration requires the HashiCorp.Vault NuGet package or direct HTTP implementation. " +
            $"Endpoint: GET {url}");
    }
}
