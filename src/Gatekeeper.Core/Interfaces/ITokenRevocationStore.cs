namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Stores revoked token JTIs. Redis primary, DB fallback.
/// </summary>
public interface ITokenRevocationStore
{
    /// <summary>
    /// Marks a token as revoked by its JTI.
    /// </summary>
    /// <param name="jti">JWT ID of the revoked token.</param>
    /// <param name="expiresAt">When the token would have expired (for cleanup).</param>
    /// <param name="ct">Cancellation token.</param>
    Task RevokeAsync(string jti, DateTimeOffset expiresAt, CancellationToken ct);

    /// <summary>
    /// Checks whether a token has been revoked.
    /// </summary>
    Task<bool> IsRevokedAsync(string jti, CancellationToken ct);
}
