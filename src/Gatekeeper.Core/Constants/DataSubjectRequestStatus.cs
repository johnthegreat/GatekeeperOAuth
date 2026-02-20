namespace Gatekeeper.Core.Constants;

/// <summary>
/// Represents the processing status of a Data Subject Access Request (DSAR).
/// </summary>
public enum DataSubjectRequestStatus
{
    /// <summary>
    /// The request has been received and is awaiting processing.
    /// </summary>
    Pending,

    /// <summary>
    /// The request is currently being processed.
    /// </summary>
    InProgress,

    /// <summary>
    /// The request has been fully processed and fulfilled.
    /// </summary>
    Completed,

    /// <summary>
    /// The request was rejected (e.g., identity could not be verified or request was invalid).
    /// </summary>
    Rejected
}
