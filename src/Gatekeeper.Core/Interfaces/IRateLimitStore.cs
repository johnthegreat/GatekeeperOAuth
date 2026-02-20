namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Rate limiting storage — Redis, in-memory, or custom backends.
/// </summary>
public interface IRateLimitStore
{
    /// <summary>
    /// Checks whether the key has exceeded the rate limit.
    /// </summary>
    Task<bool> IsRateLimitedAsync(string key, int maxRequests, TimeSpan window, CancellationToken ct);

    /// <summary>
    /// Increments the request counter for the key.
    /// </summary>
    Task IncrementAsync(string key, TimeSpan window, CancellationToken ct);

    /// <summary>
    /// Resets the counter for the key.
    /// </summary>
    Task ResetAsync(string key, CancellationToken ct);
}
