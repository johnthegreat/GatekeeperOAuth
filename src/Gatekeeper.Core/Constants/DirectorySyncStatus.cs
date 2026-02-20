namespace Gatekeeper.Core.Constants;

/// <summary>
/// Status of a directory synchronization run against an LDAP/AD source.
/// </summary>
public enum DirectorySyncStatus
{
    /// <summary>The sync job has been scheduled but has not started yet.</summary>
    NotStarted,

    /// <summary>The sync job is currently executing.</summary>
    InProgress,

    /// <summary>The sync job finished successfully.</summary>
    Completed,

    /// <summary>The sync job encountered a fatal error and did not complete.</summary>
    Failed
}
