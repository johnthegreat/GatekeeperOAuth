using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for linking and managing external identity provider accounts to Gatekeeper users.
/// </summary>
public interface IAccountLinkingService
{
    /// <summary>
    /// Links an external identity provider account to an existing user.
    /// </summary>
    /// <param name="userId">The user ID to link to.</param>
    /// <param name="identityProviderId">The external identity provider ID.</param>
    /// <param name="externalSubject">The subject identifier from the external provider.</param>
    /// <param name="externalEmail">Optional email from the external provider.</param>
    /// <param name="externalDisplayName">Optional display name from the external provider.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The created UserExternalId linkage.</returns>
    /// <exception cref="InvalidOperationException">Thrown when the linkage already exists or would create a conflict.</exception>
    Task<UserExternalId> LinkAccountAsync(
        Guid userId,
        Guid identityProviderId,
        string externalSubject,
        string? externalEmail,
        string? externalDisplayName,
        CancellationToken ct = default);

    /// <summary>
    /// Unlinks an external identity provider account from a user.
    /// </summary>
    /// <param name="userId">The user ID to unlink from.</param>
    /// <param name="externalIdLinkId">The UserExternalId linkage ID to remove.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="InvalidOperationException">Thrown when unlinking would orphan the user (no remaining credentials).</exception>
    Task UnlinkAccountAsync(Guid userId, Guid externalIdLinkId, CancellationToken ct = default);

    /// <summary>
    /// Gets all external account linkages for a user.
    /// </summary>
    /// <param name="userId">The user ID.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>List of external account linkages.</returns>
    Task<List<UserExternalId>> GetLinkedAccountsAsync(Guid userId, CancellationToken ct = default);

    /// <summary>
    /// Checks if a user has any password credentials.
    /// </summary>
    /// <param name="userId">The user ID.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>True if the user has a password credential, false otherwise.</returns>
    Task<bool> UserHasPasswordAsync(Guid userId, CancellationToken ct = default);

    /// <summary>
    /// Finds an existing user by external identity provider linkage.
    /// </summary>
    /// <param name="identityProviderId">The identity provider ID.</param>
    /// <param name="externalSubject">The external subject identifier.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The user if found, null otherwise.</returns>
    Task<User?> FindUserByExternalIdAsync(
        Guid identityProviderId,
        string externalSubject,
        CancellationToken ct = default);
}
