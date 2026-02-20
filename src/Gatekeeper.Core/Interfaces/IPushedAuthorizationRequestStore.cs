using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Storage abstraction for Pushed Authorization Requests (RFC 9126).
/// PARs are short-lived (60-90 seconds) and single-use.
/// </summary>
public interface IPushedAuthorizationRequestStore
{
    /// <summary>
    /// Creates a new PAR and returns the request_uri reference.
    /// Returns the generated request_uri (e.g., "urn:ietf:params:oauth:request_uri:abc123...").
    /// </summary>
    Task<string> CreateAsync(PushedAuthorizationRequest par, CancellationToken ct);

    /// <summary>Retrieves a PAR by its request_uri.</summary>
    Task<PushedAuthorizationRequest?> GetByRequestUriAsync(string requestUri, CancellationToken ct);

    /// <summary>
    /// Atomically consumes a PAR (single-use enforcement).
    /// Returns true if successfully consumed, false if already used or expired.
    /// </summary>
    Task<bool> ConsumeAsync(string requestUri, CancellationToken ct);

    /// <summary>Removes expired PARs. Returns the number removed.</summary>
    Task<int> RemoveExpiredAsync(CancellationToken ct);
}
