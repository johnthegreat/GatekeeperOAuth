using System.Text.Json.Serialization;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>DTO representing the full graph of a flow (nodes + edges).</summary>
public sealed record FlowGraphDto(
    Guid FlowId,
    List<FlowNodeDto> Nodes,
    List<FlowEdgeDto> Edges
);

/// <summary>DTO for a single flow node.</summary>
public sealed record FlowNodeDto(
    Guid Id,
    string NodeType,
    string Label,
    double PositionX,
    double PositionY,
    string? StepType,
    string? ConfigJson,
    string? ExpressionLanguage,
    string? Expression
);

/// <summary>DTO for a single flow edge.</summary>
public sealed record FlowEdgeDto(
    Guid Id,
    Guid SourceNodeId,
    Guid TargetNodeId,
    string? Label,
    string? Condition,
    bool IsDefault
);

/// <summary>Request to save a flow graph.</summary>
public sealed record SaveFlowGraphRequest(
    List<SaveFlowNodeRequest> Nodes,
    List<SaveFlowEdgeRequest> Edges
);

/// <summary>A node in a save-graph request.</summary>
public sealed record SaveFlowNodeRequest(
    Guid? Id,
    string NodeType,
    string Label,
    double PositionX,
    double PositionY,
    string? StepType,
    string? ConfigJson,
    string? ExpressionLanguage,
    string? Expression
);

/// <summary>An edge in a save-graph request.</summary>
public sealed record SaveFlowEdgeRequest(
    Guid? Id,
    Guid SourceNodeId,
    Guid TargetNodeId,
    string? Label,
    string? Condition,
    bool IsDefault
);

/// <summary>Result of validating a flow graph.</summary>
public sealed record FlowGraphValidationResult(
    bool IsValid,
    List<string> Errors,
    List<string> Warnings
);
