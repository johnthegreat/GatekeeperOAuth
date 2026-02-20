namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of an HRIS synchronization operation.
/// </summary>
/// <param name="Success">Whether the sync completed successfully.</param>
/// <param name="UsersCreated">Number of new users provisioned.</param>
/// <param name="UsersUpdated">Number of existing users updated.</param>
/// <param name="UsersDeactivated">Number of users deactivated (terminated employees).</param>
/// <param name="GroupsCreated">Number of new groups created.</param>
/// <param name="GroupsUpdated">Number of existing groups updated.</param>
/// <param name="Errors">List of error messages for individual record failures.</param>
/// <param name="Duration">How long the sync took.</param>
public sealed record HrisSyncResult(
    bool Success,
    int UsersCreated = 0,
    int UsersUpdated = 0,
    int UsersDeactivated = 0,
    int GroupsCreated = 0,
    int GroupsUpdated = 0,
    IReadOnlyList<string>? Errors = null,
    TimeSpan? Duration = null
);
