namespace Gatekeeper.Core.Models;

/// <summary>
/// A directed edge connecting two nodes in a visual authentication flow graph.
/// </summary>
public sealed class FlowEdge
{
    /// <summary>Primary key.</summary>
    public Guid Id { get; set; }

    /// <summary>The authentication flow this edge belongs to.</summary>
    public Guid FlowId { get; set; }

    /// <summary>The node this edge originates from.</summary>
    public Guid SourceNodeId { get; set; }

    /// <summary>The node this edge leads to.</summary>
    public Guid TargetNodeId { get; set; }

    /// <summary>Human-readable label displayed on the edge in the visual editor.</summary>
    public string? Label { get; set; }

    /// <summary>
    /// Optional condition expression for conditional branching.
    /// When set on edges from a Condition node, this determines which branch is taken.
    /// </summary>
    public string? Condition { get; set; }

    /// <summary>
    /// Whether this is the default/fallback edge from a Condition node
    /// when no other edge's condition matches.
    /// </summary>
    public bool IsDefault { get; set; }

    /// <summary>Navigation property to the owning flow.</summary>
    public AuthFlow? Flow { get; set; }

    /// <summary>Navigation property to the source node.</summary>
    public FlowNode? SourceNode { get; set; }

    /// <summary>Navigation property to the target node.</summary>
    public FlowNode? TargetNode { get; set; }
}
