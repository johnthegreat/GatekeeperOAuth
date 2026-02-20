namespace Gatekeeper.Core.Constants;

/// <summary>
/// Status of a sign-up approval request.
/// </summary>
public enum ApprovalStatus
{
    /// <summary>Approval request is awaiting admin review.</summary>
    Pending,

    /// <summary>Approval request has been approved by an admin.</summary>
    Approved,

    /// <summary>Approval request has been rejected by an admin.</summary>
    Rejected
}
