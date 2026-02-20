namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of starting an impersonation session. Contains the
/// short-lived access token with <c>act</c> claims per RFC 8693 §4.1.
/// </summary>
/// <param name="AccessToken">The plaintext access token (returned once, never persisted).</param>
/// <param name="ExpiresAt">When the impersonation token expires.</param>
/// <param name="ImpersonationSessionId">The ID of the created impersonation session.</param>
public sealed record ImpersonationResult(
    string AccessToken,
    DateTimeOffset ExpiresAt,
    Guid ImpersonationSessionId
);
