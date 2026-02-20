namespace Gatekeeper.Core.Constants;

/// <summary>
/// Represents the compliance posture of a single control within a compliance report.
/// </summary>
public enum ComplianceControlStatus
{
    /// <summary>
    /// The control is fully satisfied by the current configuration and evidence.
    /// </summary>
    Compliant = 0,

    /// <summary>
    /// The control is not satisfied; corrective action is required.
    /// </summary>
    NonCompliant = 1,

    /// <summary>
    /// The control is partially satisfied; some requirements are met but gaps remain.
    /// </summary>
    PartiallyCompliant = 2,

    /// <summary>
    /// The control does not apply to this tenant or deployment configuration.
    /// </summary>
    NotApplicable = 3
}
