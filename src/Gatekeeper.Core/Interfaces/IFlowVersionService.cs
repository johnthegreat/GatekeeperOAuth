using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages version history for authentication flows.
/// </summary>
public interface IFlowVersionService
{
    /// <summary>Creates a new version snapshot of the specified flow.</summary>
    Task<FlowVersion> CreateVersionAsync(Guid flowId, string? createdBy, string? changeDescription, CancellationToken ct);

    /// <summary>Lists all versions for a flow, ordered by version number descending.</summary>
    Task<List<FlowVersionDto>> ListVersionsAsync(Guid flowId, CancellationToken ct);

    /// <summary>Gets a specific version with full snapshot data.</summary>
    Task<FlowVersionDetailDto?> GetVersionAsync(Guid flowId, Guid versionId, CancellationToken ct);

    /// <summary>Rolls back a flow to a previous version, creating a new version entry.</summary>
    Task<FlowVersion> RollbackToVersionAsync(Guid flowId, Guid versionId, string? rolledBackBy, CancellationToken ct);

    /// <summary>Compares two versions of a flow.</summary>
    Task<FlowVersionDiffDto?> DiffVersionsAsync(Guid flowId, int fromVersion, int toVersion, CancellationToken ct);
}
