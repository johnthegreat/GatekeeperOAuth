namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Abstraction for secret storage providers (environment variables, HashiCorp Vault, AWS Secrets Manager, etc.).
/// Implementations provide get/set/delete/exists operations for named secrets.
/// </summary>
public interface ISecretStore
{
    /// <summary>
    /// Retrieves a secret value by key.
    /// </summary>
    /// <param name="key">The secret key/name.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The secret value, or <c>null</c> if the secret does not exist.</returns>
    Task<string?> GetSecretAsync(string key, CancellationToken ct = default);

    /// <summary>
    /// Stores or updates a secret value.
    /// </summary>
    /// <param name="key">The secret key/name.</param>
    /// <param name="value">The secret value to store.</param>
    /// <param name="ct">Cancellation token.</param>
    Task SetSecretAsync(string key, string value, CancellationToken ct = default);

    /// <summary>
    /// Deletes a secret by key.
    /// </summary>
    /// <param name="key">The secret key/name.</param>
    /// <param name="ct">Cancellation token.</param>
    Task DeleteSecretAsync(string key, CancellationToken ct = default);

    /// <summary>
    /// Checks whether a secret exists for the given key.
    /// </summary>
    /// <param name="key">The secret key/name.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns><c>true</c> if the secret exists; otherwise <c>false</c>.</returns>
    Task<bool> ExistsAsync(string key, CancellationToken ct = default);
}
