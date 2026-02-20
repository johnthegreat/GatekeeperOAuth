namespace Gatekeeper.Core.Constants;

/// <summary>
/// Approval workflow status for a <see cref="Models.ScriptDefinition"/>.
/// </summary>
public enum ScriptApprovalStatus
{
    /// <summary>The script is pending admin review.</summary>
    Pending = 0,

    /// <summary>The script has been approved and is ready for use.</summary>
    Approved = 1,

    /// <summary>The script was rejected and cannot be executed.</summary>
    Rejected = 2
}
