using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for managing feature flags and evaluating their state at runtime.
/// Implementations must cache flag state with a short TTL to reduce database pressure
/// while still supporting near-real-time configuration changes.
/// </summary>
public interface IFeatureFlagService
{
    /// <summary>
    /// Checks whether the named flag is currently enabled (global scope).
    /// Respects rollout percentage if configured.
    /// </summary>
    /// <param name="key">The flag key (e.g., "webauthn.enabled").</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns><c>true</c> if the flag is enabled; otherwise <c>false</c>.</returns>
    Task<bool> IsEnabledAsync(string key, CancellationToken ct);

    /// <summary>
    /// Checks whether the named flag is enabled for a specific tenant.
    /// A tenant-scoped record takes precedence over a global record with the same key.
    /// Respects rollout percentage using <paramref name="tenantId"/> as the context key when set.
    /// </summary>
    /// <param name="key">The flag key.</param>
    /// <param name="tenantId">The tenant identifier, or <c>null</c> to use global flag only.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns><c>true</c> if the flag is enabled for the given tenant context; otherwise <c>false</c>.</returns>
    Task<bool> IsEnabledAsync(string key, Guid? tenantId, CancellationToken ct);

    /// <summary>
    /// Retrieves the raw flag record including metadata such as rollout percentage and description.
    /// Returns <c>null</c> when no flag with the given key exists.
    /// </summary>
    /// <param name="key">The flag key.</param>
    /// <param name="ct">Cancellation token.</param>
    Task<FeatureFlag?> GetAsync(string key, CancellationToken ct);

    /// <summary>
    /// Returns all registered feature flags across all tenants and global scope.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    Task<IReadOnlyList<FeatureFlag>> GetAllAsync(CancellationToken ct);

    /// <summary>
    /// Persists a new feature flag. The <see cref="FeatureFlag.Id"/> is assigned by the service.
    /// </summary>
    /// <param name="flag">The flag to create.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The created flag with its assigned identifier and timestamps.</returns>
    Task<FeatureFlag> CreateAsync(FeatureFlag flag, CancellationToken ct);

    /// <summary>
    /// Updates an existing feature flag. The flag must already exist (located by <see cref="FeatureFlag.Id"/>).
    /// </summary>
    /// <param name="flag">The flag entity with updated values.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The persisted flag after update.</returns>
    Task<FeatureFlag> UpdateAsync(FeatureFlag flag, CancellationToken ct);

    /// <summary>
    /// Deletes the feature flag identified by <paramref name="key"/>.
    /// Throws <see cref="InvalidOperationException"/> when the key does not exist.
    /// </summary>
    /// <param name="key">The flag key to delete.</param>
    /// <param name="ct">Cancellation token.</param>
    Task DeleteAsync(string key, CancellationToken ct);
}
