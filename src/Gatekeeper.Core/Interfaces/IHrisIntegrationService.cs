using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Orchestrates HRIS integrations — manages configurations, dispatches sync operations
/// to the correct provider, and tracks sync status.
/// </summary>
public interface IHrisIntegrationService
{
    /// <summary>
    /// Triggers a sync for the specified integration configuration.
    /// </summary>
    Task<HrisSyncResult> TriggerSyncAsync(Guid configId, Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Gets all HRIS integration configs for a tenant.
    /// </summary>
    Task<IReadOnlyList<HrisIntegrationConfig>> GetConfigsAsync(Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Gets a specific HRIS integration config.
    /// </summary>
    Task<HrisIntegrationConfig?> GetConfigAsync(Guid id, Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Creates a new HRIS integration configuration.
    /// </summary>
    Task<HrisIntegrationConfig> CreateConfigAsync(HrisIntegrationConfig config, CancellationToken ct);

    /// <summary>
    /// Updates an existing HRIS integration configuration.
    /// </summary>
    Task<HrisIntegrationConfig?> UpdateConfigAsync(HrisIntegrationConfig config, CancellationToken ct);

    /// <summary>
    /// Deletes an HRIS integration configuration.
    /// </summary>
    Task<bool> DeleteConfigAsync(Guid id, Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Tests connectivity for an HRIS integration.
    /// </summary>
    Task<bool> TestConnectionAsync(Guid configId, Guid tenantId, CancellationToken ct);
}
