namespace Gatekeeper.Core.Constants;

/// <summary>
/// The effect of a policy rule evaluation.
/// </summary>
public enum PolicyEffect
{
    /// <summary>Policy allows access.</summary>
    Allow,

    /// <summary>Policy denies access.</summary>
    Deny
}
