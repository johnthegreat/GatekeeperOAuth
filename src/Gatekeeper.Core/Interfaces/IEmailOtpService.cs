namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for generating and verifying email one-time passwords (OTPs).
/// OTP codes are SHA-256 hashed before storage; plaintext is returned to the caller once.
/// </summary>
public interface IEmailOtpService
{
    /// <summary>
    /// Generates a 6-digit OTP, hashes it with SHA-256, stores the hash,
    /// and returns the plaintext code. Any existing unexpired codes for the
    /// same email are invalidated. The code has a 10-minute TTL.
    /// </summary>
    /// <param name="userId">The user requesting the OTP.</param>
    /// <param name="email">The email address to associate with the OTP.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The plaintext 6-digit code (returned only once, never persisted).</returns>
    Task<string> GenerateOtpAsync(Guid userId, string email, CancellationToken ct = default);

    /// <summary>
    /// Verifies an email OTP. Returns the associated user ID if valid.
    /// Maximum 3 attempts before the code is invalidated. 10-minute TTL.
    /// Uses constant-time comparison on the hash.
    /// </summary>
    /// <param name="email">The email address the OTP was sent to.</param>
    /// <param name="code">The plaintext 6-digit code to verify.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The user ID if the code is valid; otherwise <c>null</c>.</returns>
    Task<Guid?> VerifyOtpAsync(string email, string code, CancellationToken ct = default);
}
