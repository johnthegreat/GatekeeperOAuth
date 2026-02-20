using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Imports users, clients, roles, and identity providers from an external identity platform.
/// Each source platform (Keycloak, Auth0, Cognito) has a specific implementation.
/// </summary>
public interface IMigrationImporter
{
    /// <summary>The source platform type this importer supports.</summary>
    MigrationSourceType SourceType { get; }

    /// <summary>
    /// Validates the import data without making changes.
    /// Returns a report with what would be imported/skipped/errored.
    /// </summary>
    /// <param name="importData">A readable stream containing the platform-specific export data.</param>
    /// <param name="options">Options that control validation behaviour (batch size, conflict resolution, etc.).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// A <see cref="MigrationReport"/> describing what would be imported, skipped, or rejected
    /// if the operation were run live. No data is written to the database.
    /// </returns>
    Task<MigrationReport> ValidateAsync(Stream importData, MigrationOptions options, CancellationToken ct);

    /// <summary>
    /// Imports users from the migration data.
    /// </summary>
    /// <param name="importData">A readable stream containing the platform-specific export data.</param>
    /// <param name="options">Options controlling import behaviour (dry-run, conflict resolution, batch size, etc.).</param>
    /// <param name="tenantId">The unique identifier of the target tenant into which users are imported.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="MigrationReport"/> summarising the import outcome for user accounts.</returns>
    Task<MigrationReport> ImportUsersAsync(Stream importData, MigrationOptions options, Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Imports clients (applications) from the migration data.
    /// </summary>
    /// <param name="importData">A readable stream containing the platform-specific export data.</param>
    /// <param name="options">Options controlling import behaviour (dry-run, conflict resolution, batch size, etc.).</param>
    /// <param name="tenantId">The unique identifier of the target tenant into which clients are imported.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="MigrationReport"/> summarising the import outcome for OAuth clients.</returns>
    Task<MigrationReport> ImportClientsAsync(Stream importData, MigrationOptions options, Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Imports roles and their assignments from the migration data.
    /// </summary>
    /// <param name="importData">A readable stream containing the platform-specific export data.</param>
    /// <param name="options">Options controlling import behaviour (dry-run, conflict resolution, batch size, etc.).</param>
    /// <param name="tenantId">The unique identifier of the target tenant into which roles are imported.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="MigrationReport"/> summarising the import outcome for roles.</returns>
    Task<MigrationReport> ImportRolesAsync(Stream importData, MigrationOptions options, Guid tenantId, CancellationToken ct);

    /// <summary>
    /// Performs a full import of all supported entity types.
    /// Processes users, clients, roles, and identity providers in a single pass, honouring
    /// the <see cref="MigrationOptions.ImportUsers"/>, <see cref="MigrationOptions.ImportClients"/>,
    /// <see cref="MigrationOptions.ImportRoles"/>, and <see cref="MigrationOptions.ImportIdentityProviders"/>
    /// flags to selectively skip entity categories.
    /// </summary>
    /// <param name="importData">A readable stream containing the platform-specific export data.</param>
    /// <param name="options">Options controlling import behaviour (dry-run, conflict resolution, batch size, etc.).</param>
    /// <param name="tenantId">The unique identifier of the target tenant.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A consolidated <see cref="MigrationReport"/> covering all entity types.</returns>
    Task<MigrationReport> ImportAllAsync(Stream importData, MigrationOptions options, Guid tenantId, CancellationToken ct);
}
