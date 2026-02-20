namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for creating and verifying email magic link tokens.
/// Tokens are SHA-256 hashed before storage; plaintext is returned to the caller once.
/// </summary>
public interface IEmailMagicLinkService
{
    /// <summary>
    /// Creates a magic link token, hashes it with SHA-256, stores the hash,
    /// and returns the plaintext token. The token has a 15-minute TTL.
    /// </summary>
    /// <param name="userId">The user requesting the magic link.</param>
    /// <param name="email">The email address to associate with the token.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The plaintext token (returned only once, never persisted).</returns>
    Task<string> CreateMagicLinkTokenAsync(Guid userId, string email, CancellationToken ct = default);

    /// <summary>
    /// Verifies a magic link token. Returns the associated user ID if valid,
    /// or <c>null</c> if the token is expired, consumed, or invalid.
    /// Uses constant-time comparison. Tokens are single-use.
    /// </summary>
    /// <param name="token">The plaintext token to verify.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The user ID if the token is valid; otherwise <c>null</c>.</returns>
    Task<Guid?> VerifyMagicLinkTokenAsync(string token, CancellationToken ct = default);
}
