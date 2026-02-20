using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for managing visual flow graphs — CRUD, validation, and
/// compilation of graph representations into the flat step format
/// consumed by <see cref="IAuthFlowOrchestrator"/>.
/// </summary>
public interface IFlowDesignerService
{
    /// <summary>Gets the graph (nodes + edges) for a flow.</summary>
    Task<FlowGraphDto?> GetGraphAsync(Guid flowId, CancellationToken ct);

    /// <summary>Saves (replaces) the entire graph for a flow.</summary>
    Task<FlowGraphDto> SaveGraphAsync(Guid flowId, SaveFlowGraphRequest request, CancellationToken ct);

    /// <summary>Validates graph structure and returns any errors/warnings.</summary>
    Task<FlowGraphValidationResult> ValidateGraphAsync(Guid flowId, CancellationToken ct);

    /// <summary>Compiles the graph into an ordered list of AuthFlowStepDefinitions and updates the flow's StepsJson.</summary>
    Task<List<AuthFlowStepDefinition>> CompileGraphAsync(Guid flowId, CancellationToken ct);
}
