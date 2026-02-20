namespace Gatekeeper.Core.Models;

/// <summary>
/// A node in a visual authentication flow graph. Each node represents a step,
/// condition, fork/join point, or the start/end of the flow.
/// </summary>
public sealed class FlowNode
{
    /// <summary>Primary key.</summary>
    public Guid Id { get; set; }

    /// <summary>The authentication flow this node belongs to.</summary>
    public Guid FlowId { get; set; }

    /// <summary>The type of this node.</summary>
    public Constants.FlowNodeType NodeType { get; set; }

    /// <summary>Human-readable label displayed in the visual editor.</summary>
    public string Label { get; set; } = string.Empty;

    /// <summary>Horizontal position in the visual editor canvas.</summary>
    public double PositionX { get; set; }

    /// <summary>Vertical position in the visual editor canvas.</summary>
    public double PositionY { get; set; }

    /// <summary>
    /// For Step nodes: the auth flow step type to execute (e.g. "PasswordVerify", "MfaChallenge").
    /// Null for non-step node types.
    /// </summary>
    public string? StepType { get; set; }

    /// <summary>
    /// JSON-serialized configuration passed to the step implementation at runtime.
    /// Null for non-step node types.
    /// </summary>
    public string? ConfigJson { get; set; }

    /// <summary>
    /// For Condition nodes: the expression language used for evaluation.
    /// Null for non-condition node types.
    /// </summary>
    public Constants.ExpressionLanguage? ExpressionLanguage { get; set; }

    /// <summary>
    /// For Condition nodes: the expression to evaluate.
    /// Null for non-condition node types.
    /// </summary>
    public string? Expression { get; set; }

    /// <summary>Navigation property to the owning flow.</summary>
    public AuthFlow? Flow { get; set; }

    /// <summary>Edges originating from this node.</summary>
    public List<FlowEdge> OutgoingEdges { get; set; } = [];

    /// <summary>Edges terminating at this node.</summary>
    public List<FlowEdge> IncomingEdges { get; set; } = [];
}
