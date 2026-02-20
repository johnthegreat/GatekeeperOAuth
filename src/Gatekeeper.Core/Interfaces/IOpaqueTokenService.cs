using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages opaque (reference) access tokens as an alternative to self-contained JWTs.
/// Opaque tokens provide better revocation control at the cost of introspection latency.
/// </summary>
public interface IOpaqueTokenService
{
    /// <summary>
    /// Creates a new opaque access token and stores its metadata.
    /// Returns the raw token string (only returned once, never persisted).
    /// </summary>
    /// <param name="clientId">Client ID (Guid, not OAuth client_id string).</param>
    /// <param name="userId">User ID (null for client_credentials grants).</param>
    /// <param name="scopes">List of granted scopes.</param>
    /// <param name="lifetimeSeconds">Token lifetime in seconds.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The opaque token string (e.g., "ot_abc123...").</returns>
    Task<string> CreateTokenAsync(
        Guid clientId,
        Guid? userId,
        IEnumerable<string> scopes,
        int lifetimeSeconds,
        CancellationToken ct);

    /// <summary>
    /// Introspects an opaque token (RFC 7662).
    /// Returns token metadata if valid and active, null otherwise.
    /// </summary>
    /// <param name="token">The raw opaque token string.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Token metadata if active, null if invalid/expired/revoked.</returns>
    Task<OpaqueToken?> IntrospectAsync(string token, CancellationToken ct);

    /// <summary>
    /// Revokes an opaque token by its raw token string.
    /// </summary>
    /// <param name="token">The raw opaque token string.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>True if revoked, false if not found.</returns>
    Task<bool> RevokeAsync(string token, CancellationToken ct);

    /// <summary>
    /// Revokes all opaque tokens for a given client and user.
    /// </summary>
    /// <param name="clientId">Client ID (Guid).</param>
    /// <param name="userId">User ID.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Number of tokens revoked.</returns>
    Task<int> RevokeAllForUserAsync(Guid clientId, Guid userId, CancellationToken ct);
}
