namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Generates and validates anti-CSRF tokens.
/// Phase 1 binds tokens to IP + User-Agent; Phase 3+ binds to sessions.
/// </summary>
public interface ICsrfTokenProvider
{
    /// <summary>
    /// Generates a new CSRF token bound to the given binding key (e.g. IP + UA hash).
    /// </summary>
    Task<string> GenerateTokenAsync(string bindingKey, CancellationToken ct);

    /// <summary>
    /// Validates a CSRF token against the binding key.
    /// Returns true if valid and not expired.
    /// </summary>
    Task<bool> ValidateTokenAsync(string token, string bindingKey, CancellationToken ct);
}
