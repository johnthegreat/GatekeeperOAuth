using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// In-memory DPoP nonce store for RFC 9449 server-nonce support.
/// Generates cryptographically random nonces and tracks their validity with TTL expiry.
/// </summary>
/// <remarks>
/// TODO:REDIS — Replace with Redis-backed nonce store for multi-instance deployments.
/// In a distributed deployment, nonces issued by one instance must be validatable by any other.
/// </remarks>
public sealed class DPoPNonceStore
{
    private readonly ConcurrentDictionary<string, DateTimeOffset> _nonces = new();
    private readonly TimeSpan _nonceLifetime;
    private int _cleanupCounter;

    /// <summary>
    /// Initializes a new instance of <see cref="DPoPNonceStore"/> with the specified nonce lifetime.
    /// </summary>
    /// <param name="nonceLifetimeSeconds">The lifetime of each nonce in seconds.</param>
    public DPoPNonceStore(int nonceLifetimeSeconds)
    {
        _nonceLifetime = TimeSpan.FromSeconds(nonceLifetimeSeconds);
    }

    /// <summary>
    /// Generates a new cryptographically random nonce, stores it with a TTL, and returns
    /// its base64url-encoded value.
    /// </summary>
    /// <returns>A base64url-encoded nonce string (32 random bytes).</returns>
    public string GenerateNonce()
    {
        byte[] randomBytes = RandomNumberGenerator.GetBytes(32);
        string nonce = Base64UrlEncode(randomBytes);

        DateTimeOffset expiresAt = DateTimeOffset.UtcNow.Add(_nonceLifetime);
        _nonces[nonce] = expiresAt;

        // Opportunistic cleanup every ~100 nonce generations to prevent unbounded growth.
        if (Interlocked.Increment(ref _cleanupCounter) % 100 == 0)
        {
            CleanupExpired();
        }

        return nonce;
    }

    /// <summary>
    /// Validates that a nonce was previously issued and has not expired.
    /// Valid nonces are consumed (single-use).
    /// </summary>
    /// <param name="nonce">The nonce value to validate.</param>
    /// <returns><c>true</c> if the nonce is valid and unexpired; otherwise <c>false</c>.</returns>
    public bool ValidateNonce(string nonce)
    {
        if (!_nonces.TryRemove(nonce, out DateTimeOffset expiresAt))
        {
            return false;
        }

        return DateTimeOffset.UtcNow <= expiresAt;
    }

    /// <summary>
    /// Removes all expired nonces from the store.
    /// </summary>
    private void CleanupExpired()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (var kvp in _nonces)
        {
            if (now > kvp.Value)
            {
                _nonces.TryRemove(kvp.Key, out _);
            }
        }
    }

    /// <summary>
    /// Encodes bytes as base64url (RFC 4648 §5) without padding.
    /// </summary>
    private static string Base64UrlEncode(byte[] data)
    {
        return Convert.ToBase64String(data)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }
}
