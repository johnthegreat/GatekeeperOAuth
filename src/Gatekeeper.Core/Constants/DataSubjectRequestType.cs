namespace Gatekeeper.Core.Constants;

/// <summary>
/// Represents the type of a Data Subject Access Request (DSAR) under GDPR / privacy regulations.
/// </summary>
public enum DataSubjectRequestType
{
    /// <summary>
    /// The data subject requests a portable export of all personal data held about them.
    /// </summary>
    Export,

    /// <summary>
    /// The data subject exercises their right to erasure ("right to be forgotten").
    /// </summary>
    Delete,

    /// <summary>
    /// The data subject requests correction of inaccurate personal data.
    /// </summary>
    Rectify
}
