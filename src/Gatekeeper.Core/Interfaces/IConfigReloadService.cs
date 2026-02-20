namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service that triggers a hot configuration reload at runtime.
/// Clears in-memory caches (including feature flag cache) and publishes
/// a domain event so downstream subscribers can react to the change.
/// </summary>
public interface IConfigReloadService
{
    /// <summary>
    /// Clears all in-process caches and raises a <c>ConfigurationChanged</c> domain event.
    /// Configuration values bound via <c>IOptionsMonitor&lt;T&gt;</c> reload automatically;
    /// this method handles anything that needs explicit invalidation (e.g., <c>IMemoryCache</c>).
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    Task ReloadAsync(CancellationToken ct);
}
