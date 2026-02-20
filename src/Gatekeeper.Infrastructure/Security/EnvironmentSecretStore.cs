using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Default <see cref="ISecretStore"/> implementation that reads from and writes to environment variables.
/// Suitable for development and containerized deployments where secrets are injected via environment.
/// </summary>
public sealed class EnvironmentSecretStore : ISecretStore
{
    private readonly ILogger<EnvironmentSecretStore> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="EnvironmentSecretStore"/>.
    /// </summary>
    /// <param name="logger">Logger instance.</param>
    public EnvironmentSecretStore(ILogger<EnvironmentSecretStore> logger)
    {
        _logger = logger;
    }

    /// <inheritdoc />
    public Task<string?> GetSecretAsync(string key, CancellationToken ct = default)
    {
        string? value = Environment.GetEnvironmentVariable(key);
        _logger.LogDebug("GetSecretAsync for key {Key}: {Found}", key, value is not null ? "found" : "not found");
        return Task.FromResult(value);
    }

    /// <inheritdoc />
    public Task SetSecretAsync(string key, string value, CancellationToken ct = default)
    {
        Environment.SetEnvironmentVariable(key, value);
        _logger.LogDebug("SetSecretAsync for key {Key}", key);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task DeleteSecretAsync(string key, CancellationToken ct = default)
    {
        Environment.SetEnvironmentVariable(key, null);
        _logger.LogDebug("DeleteSecretAsync for key {Key}", key);
        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task<bool> ExistsAsync(string key, CancellationToken ct = default)
    {
        bool exists = Environment.GetEnvironmentVariable(key) is not null;
        return Task.FromResult(exists);
    }
}
