using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Storage abstraction for refresh tokens (hashed).
/// Supports rotation chains and reuse detection via family IDs.
/// </summary>
public interface IRefreshTokenStore
{
    /// <summary>Stores a new refresh token.</summary>
    Task CreateAsync(RefreshToken token, CancellationToken ct);

    /// <summary>Retrieves a refresh token by its SHA-256 hash.</summary>
    Task<RefreshToken?> GetByTokenHashAsync(string tokenHash, CancellationToken ct);

    /// <summary>Atomically rotates: revokes the old token and stores the new one.</summary>
    Task<RefreshToken> RotateAsync(string oldTokenHash, RefreshToken newToken, CancellationToken ct);

    /// <summary>Revokes a single refresh token.</summary>
    Task RevokeAsync(string tokenHash, CancellationToken ct);

    /// <summary>Revokes all tokens in a family (reuse detection response).</summary>
    Task RevokeEntireFamilyAsync(string familyId, CancellationToken ct);

    /// <summary>Removes expired refresh tokens. Returns the number removed.</summary>
    Task<int> RemoveExpiredAsync(CancellationToken ct);
}
