using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Creates, signs, and validates JWT access tokens.
/// </summary>
public interface ITokenService
{
    /// <summary>
    /// Creates and signs a JWT access token.
    /// </summary>
    Task<string> CreateAccessTokenAsync(
        string subject,
        string clientId,
        IEnumerable<string> scopes,
        IReadOnlyDictionary<string, object>? additionalClaims,
        int lifetimeSeconds,
        CancellationToken ct);

    /// <summary>
    /// Validates a JWT access token and returns its claims.
    /// </summary>
    Task<TokenValidationResult> ValidateAccessTokenAsync(string token, CancellationToken ct);

    /// <summary>
    /// Introspects a token per RFC 7662.
    /// </summary>
    Task<IntrospectionResult> IntrospectTokenAsync(string token, CancellationToken ct);

    /// <summary>
    /// Creates and signs an OIDC ID token.
    /// </summary>
    Task<string> CreateIdTokenAsync(
        string subject, string clientId, IEnumerable<string> scopes,
        string? nonce, string? accessToken, DateTimeOffset authTime,
        IReadOnlyDictionary<string, object>? additionalClaims,
        int lifetimeSeconds, CancellationToken ct);

    /// <summary>
    /// Generates a cryptographically random refresh token (plaintext).
    /// </summary>
    string CreateRefreshToken();
}
