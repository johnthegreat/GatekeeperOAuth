namespace Gatekeeper.Core.Constants;

/// <summary>
/// Identifies the type of a node within a visual auth flow graph.
/// </summary>
public enum FlowNodeType
{
    /// <summary>The single entry point of the flow.</summary>
    Start = 0,
    /// <summary>A terminal node where the flow completes successfully.</summary>
    End = 1,
    /// <summary>Executes an authentication step (maps to AuthFlowStepType).</summary>
    Step = 2,
    /// <summary>Evaluates a condition expression to choose an outgoing edge.</summary>
    Condition = 3,
    /// <summary>Splits execution into parallel branches.</summary>
    Fork = 4,
    /// <summary>Waits for all incoming parallel branches to complete.</summary>
    Join = 5
}
