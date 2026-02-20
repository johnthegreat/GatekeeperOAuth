namespace Gatekeeper.Core.Constants;

/// <summary>
/// Determines how the migration importer resolves conflicts when an entity already exists in the target system.
/// </summary>
public enum MigrationConflictResolution
{
    /// <summary>
    /// Skip the incoming entity entirely when a conflict is detected.
    /// The existing record in the target system is left unchanged.
    /// </summary>
    Skip,

    /// <summary>
    /// Replace the existing entity in the target system with the incoming data.
    /// All fields from the import source overwrite the current values.
    /// </summary>
    Overwrite,

    /// <summary>
    /// Retain whichever version has the more recent last-modified timestamp.
    /// If the imported entity is older than the target record, it is skipped.
    /// </summary>
    NewestWins,

    /// <summary>
    /// Merge non-null properties from the imported entity into the existing record.
    /// Fields that are null or absent in the import source are left unchanged.
    /// </summary>
    MergeProperties
}
