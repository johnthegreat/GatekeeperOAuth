using System.Collections.Concurrent;
using System.Security.Cryptography;
using Gatekeeper.Core.Interfaces;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// In-memory CSRF token provider for Phase 1.
/// Replaced by Redis-backed provider in multi-instance deployments.
/// Tokens expire after 1 hour.
/// </summary>
public sealed class InMemoryCsrfTokenProvider : ICsrfTokenProvider
{
    private static readonly TimeSpan TokenLifetime = TimeSpan.FromHours(1);

    private readonly ConcurrentDictionary<string, (string BindingKey, DateTimeOffset ExpiresAt)> _tokens = new();

    /// <inheritdoc />
    public Task<string> GenerateTokenAsync(string bindingKey, CancellationToken ct)
    {
        byte[] randomBytes = RandomNumberGenerator.GetBytes(32);
        string token = Convert.ToBase64String(randomBytes)
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

        DateTimeOffset expiresAt = DateTimeOffset.UtcNow.Add(TokenLifetime);

        // Key by token hash to avoid storing raw tokens.
        string tokenKey = HashToken(token);
        _tokens[tokenKey] = (bindingKey, expiresAt);

        // Opportunistic cleanup of expired tokens.
        CleanupExpired();

        return Task.FromResult(token);
    }

    /// <inheritdoc />
    public Task<bool> ValidateTokenAsync(string token, string bindingKey, CancellationToken ct)
    {
        string tokenKey = HashToken(token);

        if (!_tokens.TryRemove(tokenKey, out var entry))
            return Task.FromResult(false);

        if (DateTimeOffset.UtcNow > entry.ExpiresAt)
            return Task.FromResult(false);

        // Constant-time comparison of binding keys.
        bool bindingMatch = CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.UTF8.GetBytes(entry.BindingKey),
            System.Text.Encoding.UTF8.GetBytes(bindingKey));

        return Task.FromResult(bindingMatch);
    }

    private static string HashToken(string token)
    {
        byte[] hash = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(token));
        return Convert.ToHexString(hash);
    }

    private void CleanupExpired()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (var kvp in _tokens)
        {
            if (now > kvp.Value.ExpiresAt)
                _tokens.TryRemove(kvp.Key, out _);
        }
    }
}
