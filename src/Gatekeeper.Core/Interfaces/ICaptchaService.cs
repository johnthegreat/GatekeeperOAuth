namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Service for verifying CAPTCHA tokens to prevent automated attacks.
/// Supports multiple CAPTCHA providers (reCAPTCHA, hCaptcha, Turnstile, etc.).
/// </summary>
public interface ICaptchaService
{
    /// <summary>
    /// Verifies a CAPTCHA token submitted by the user.
    /// </summary>
    /// <param name="token">The CAPTCHA response token from the client.</param>
    /// <param name="remoteIp">The user's IP address (optional, for additional validation).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// True if the CAPTCHA token is valid, false otherwise.
    /// Returns true if CAPTCHA is disabled (fail-open for availability).
    /// </returns>
    Task<bool> VerifyTokenAsync(string token, string? remoteIp, CancellationToken ct);
}
