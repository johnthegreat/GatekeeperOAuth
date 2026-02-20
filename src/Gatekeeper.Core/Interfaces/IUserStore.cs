using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Custom user storage backend (SPI). Phase 6+, interface defined in Phase 1.
/// Implementations are registered via DI and selected by <see cref="IUserStoreFactory"/>.
/// </summary>
public interface IUserStore
{
    /// <summary>Finds a user by internal ID.</summary>
    Task<User?> FindByIdAsync(Guid userId, CancellationToken ct);

    /// <summary>Finds a user by username.</summary>
    Task<User?> FindByUsernameAsync(string username, CancellationToken ct);

    /// <summary>Finds a user by email address.</summary>
    Task<User?> FindByEmailAsync(string email, CancellationToken ct);

    /// <summary>Creates a new user.</summary>
    Task<User> CreateAsync(User user, CancellationToken ct);

    /// <summary>Updates an existing user.</summary>
    Task<User> UpdateAsync(User user, CancellationToken ct);

    /// <summary>Deletes a user by ID.</summary>
    Task DeleteAsync(Guid userId, CancellationToken ct);

    /// <summary>Authenticates a user by username and password hash verification.</summary>
    /// <remarks>
    /// The store ONLY retrieves the user by username. Actual password verification
    /// is performed by the calling service using <see cref="IPasswordHasher"/>.
    /// Returns <see langword="null"/> if no user with the given username exists.
    /// </remarks>
    Task<User?> AuthenticateAsync(string username, string passwordHash, CancellationToken ct);

    /// <summary>Finds a user by external identity provider ID.</summary>
    /// <param name="provider">The internal name of the identity provider (e.g. "google", "planning_center").</param>
    /// <param name="externalId">The subject identifier issued by the external provider.</param>
    /// <param name="ct">Cancellation token.</param>
    Task<User?> FindByExternalIdAsync(string provider, string externalId, CancellationToken ct);

    /// <summary>Searches users by a query string (matches username, email, or display name).</summary>
    /// <param name="tenantId">Tenant to search within.</param>
    /// <param name="query">Substring to match against username, email, or display name.</param>
    /// <param name="page">1-based page number.</param>
    /// <param name="pageSize">Maximum number of results per page.</param>
    /// <param name="ct">Cancellation token.</param>
    Task<IReadOnlyList<User>> SearchAsync(Guid tenantId, string query, int page, int pageSize, CancellationToken ct);

    /// <summary>Checks if a user exists with the given email.</summary>
    Task<bool> ExistsByEmailAsync(string email, CancellationToken ct);
}
