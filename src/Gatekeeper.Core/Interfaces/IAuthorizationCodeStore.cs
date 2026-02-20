using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Storage abstraction for authorization codes (hashed).
/// Codes are single-use and short-lived.
/// </summary>
public interface IAuthorizationCodeStore
{
    /// <summary>Creates a new authorization code, returns the plaintext code.</summary>
    Task<string> CreateAsync(AuthorizationCode code, CancellationToken ct);

    /// <summary>Retrieves an authorization code by its SHA-256 hash.</summary>
    Task<AuthorizationCode?> GetByCodeHashAsync(string codeHash, CancellationToken ct);

    /// <summary>Atomically consumes a code (single-use enforcement). Returns true if consumed.</summary>
    Task<bool> ConsumeAsync(string codeHash, CancellationToken ct);

    /// <summary>Removes expired authorization codes. Returns the number removed.</summary>
    Task<int> RemoveExpiredAsync(CancellationToken ct);
}
