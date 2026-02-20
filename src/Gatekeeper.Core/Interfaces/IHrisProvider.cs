using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Provider interface for HRIS (Human Resource Information System) integrations.
/// Each implementation handles a specific HRIS platform (BambooHR, Workday, etc.).
/// </summary>
public interface IHrisProvider
{
    /// <summary>
    /// The HRIS provider type this implementation handles.
    /// </summary>
    HrisProviderType ProviderType { get; }

    /// <summary>
    /// Synchronizes users from the HRIS provider into Gatekeeper.
    /// Maps employee records to users, handles creates/updates/deactivations.
    /// </summary>
    /// <param name="config">The HRIS integration configuration.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Sync result with counts and any errors.</returns>
    Task<HrisSyncResult> SyncUsersAsync(HrisIntegrationConfig config, CancellationToken ct);

    /// <summary>
    /// Synchronizes groups/departments from the HRIS provider into Gatekeeper.
    /// Maps department hierarchy to groups.
    /// </summary>
    /// <param name="config">The HRIS integration configuration.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Sync result with counts and any errors.</returns>
    Task<HrisSyncResult> SyncGroupsAsync(HrisIntegrationConfig config, CancellationToken ct);

    /// <summary>
    /// Tests connectivity to the HRIS provider.
    /// </summary>
    /// <param name="config">The HRIS integration configuration.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>True if connection is successful.</returns>
    Task<bool> TestConnectionAsync(HrisIntegrationConfig config, CancellationToken ct);
}
