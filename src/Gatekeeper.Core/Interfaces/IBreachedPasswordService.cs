namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for checking if passwords have been compromised in data breaches.
/// Uses Have I Been Pwned (HIBP) Pwned Passwords API with k-anonymity.
/// </summary>
public interface IBreachedPasswordService
{
    /// <summary>
    /// Checks if a password has been found in known data breaches.
    /// Uses k-anonymity by only sending the first 5 characters of the SHA-1 hash.
    /// </summary>
    /// <param name="password">The plaintext password to check.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// True if the password was found in breaches, false otherwise.
    /// Returns false if the API is unavailable (fail-open for availability).
    /// </returns>
    Task<bool> IsPasswordBreachedAsync(string password, CancellationToken ct);

    /// <summary>
    /// Gets the number of times a password has been seen in data breaches.
    /// Uses k-anonymity by only sending the first 5 characters of the SHA-1 hash.
    /// </summary>
    /// <param name="password">The plaintext password to check.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// The number of times the password was found in breaches, or 0 if not found or API unavailable.
    /// </returns>
    Task<int> GetBreachCountAsync(string password, CancellationToken ct);
}
