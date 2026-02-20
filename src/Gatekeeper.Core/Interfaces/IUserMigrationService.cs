namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for migrating users from legacy systems, including lazy password
/// hash upgrades on first login and bulk import from JSON/CSV.
/// </summary>
public interface IUserMigrationService
{
    /// <summary>
    /// Attempts to migrate a user's legacy bcrypt password hash to Argon2id.
    /// If the stored credential starts with a bcrypt prefix (<c>$2a$</c> or <c>$2b$</c>),
    /// verifies the plain password against the legacy hash and re-hashes with Argon2id.
    /// </summary>
    /// <param name="userId">The unique identifier of the user.</param>
    /// <param name="plainPassword">The plaintext password supplied during login.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// <see langword="true"/> if a legacy hash was detected, verified, and upgraded;
    /// <see langword="false"/> if the hash is not a legacy format or verification failed.
    /// </returns>
    Task<bool> TryMigrateLegacyHashAsync(Guid userId, string plainPassword, CancellationToken ct);

    /// <summary>
    /// Imports users from a JSON stream containing an array of user objects.
    /// Each object should have <c>username</c>, <c>email</c>, and <c>password</c> properties.
    /// </summary>
    /// <param name="jsonStream">A readable stream containing a JSON array of user records.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The number of users successfully imported.</returns>
    Task<int> ImportUsersFromJsonAsync(Stream jsonStream, CancellationToken ct);

    /// <summary>
    /// Imports users from a CSV stream. The first row must be a header row containing
    /// at least <c>username</c>, <c>email</c>, and <c>password</c> columns.
    /// </summary>
    /// <param name="csvStream">A readable stream containing CSV user data.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The number of users successfully imported.</returns>
    Task<int> ImportUsersFromCsvAsync(Stream csvStream, CancellationToken ct);
}
