namespace Gatekeeper.Core.Models;

/// <summary>
/// Captures a point-in-time snapshot of an authentication flow,
/// enabling version history, rollback, and diff comparison.
/// </summary>
public sealed class FlowVersion
{
    /// <summary>Primary key.</summary>
    public Guid Id { get; set; }

    /// <summary>The authentication flow this version belongs to.</summary>
    public Guid FlowId { get; set; }

    /// <summary>Monotonically increasing version number within the flow.</summary>
    public int VersionNumber { get; set; }

    /// <summary>Snapshot of the StepsJson at the time this version was created.</summary>
    public string StepsJsonSnapshot { get; set; } = "[]";

    /// <summary>
    /// JSON snapshot of the flow's visual graph (nodes + edges) at this version.
    /// Null if the flow was edited via the flat steps API rather than the graph designer.
    /// </summary>
    public string? GraphSnapshot { get; set; }

    /// <summary>UTC timestamp when this version was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Identifier of the user/admin who created this version.</summary>
    public string? CreatedBy { get; set; }

    /// <summary>Optional human-readable description of what changed in this version.</summary>
    public string? ChangeDescription { get; set; }

    /// <summary>Navigation property to the owning flow.</summary>
    public AuthFlow? Flow { get; set; }
}
