using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// User management service — CRUD, credential validation, login tracking.
/// </summary>
public interface IUserService
{
    /// <summary>Finds a user by internal ID.</summary>
    Task<User?> FindByIdAsync(Guid id, CancellationToken ct);

    /// <summary>Finds a user by username.</summary>
    Task<User?> FindByUsernameAsync(string username, CancellationToken ct);

    /// <summary>Finds a user by email address.</summary>
    Task<User?> FindByEmailAsync(string email, CancellationToken ct);

    /// <summary>Lists users for a tenant with pagination.</summary>
    Task<IReadOnlyList<User>> ListAsync(Guid tenantId, int page, int pageSize, CancellationToken ct);

    /// <summary>Creates a new user with an initial password.</summary>
    Task<User> CreateAsync(User user, string password, CancellationToken ct);

    /// <summary>Updates an existing user.</summary>
    Task<User> UpdateAsync(User user, CancellationToken ct);

    /// <summary>Deletes a user by internal ID.</summary>
    Task DeleteAsync(Guid id, CancellationToken ct);

    /// <summary>Validates a user's password.</summary>
    Task<bool> ValidatePasswordAsync(Guid userId, string password, CancellationToken ct);

    /// <summary>Records a failed login attempt (increments counter, may lock).</summary>
    Task RecordLoginFailureAsync(Guid userId, CancellationToken ct);

    /// <summary>Records a successful login (resets counter, updates timestamp).</summary>
    Task RecordLoginSuccessAsync(Guid userId, CancellationToken ct);
}
