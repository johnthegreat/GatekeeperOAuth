using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;
using System.Security.Cryptography;
using System.Text;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Stub implementation of RFC 8471 Token Binding. Extracts and validates
/// token binding hashes from the <c>Sec-Token-Binding</c> header.
/// Full implementation requires TLS extension support at the transport layer;
/// this implementation handles the application-layer hash comparison.
/// </summary>
public sealed class TokenBindingService : ITokenBindingService
{
    private readonly ILogger<TokenBindingService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="TokenBindingService"/>.
    /// </summary>
    public TokenBindingService(ILogger<TokenBindingService> logger)
    {
        _logger = logger;
    }

    /// <inheritdoc />
    public string? ExtractBindingHash(string? secTokenBindingHeader)
    {
        if (string.IsNullOrWhiteSpace(secTokenBindingHeader))
            return null;

        try
        {
            // The Sec-Token-Binding header contains a base64url-encoded token
            // binding message. We hash the raw value to produce the tbh claim.
            byte[] headerBytes = Encoding.UTF8.GetBytes(secTokenBindingHeader);
            byte[] hash = SHA256.HashData(headerBytes);
            string tbh = Convert.ToBase64String(hash)
                .TrimEnd('=')
                .Replace('+', '-')
                .Replace('/', '_');

            _logger.LogDebug("Extracted token binding hash: {Tbh}", tbh);
            return tbh;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to extract token binding hash from header");
            return null;
        }
    }

    /// <inheritdoc />
    public bool ValidateBinding(string? tokenBindingHash, string? requestBindingHash)
    {
        // Both null = no binding in play — valid.
        if (tokenBindingHash is null && requestBindingHash is null)
            return true;

        // One present, one absent = mismatch.
        if (tokenBindingHash is null || requestBindingHash is null)
        {
            _logger.LogWarning(
                "Token binding mismatch: token has tbh={TokenTbh}, request has tbh={RequestTbh}",
                tokenBindingHash ?? "(null)", requestBindingHash ?? "(null)");
            return false;
        }

        bool match = string.Equals(tokenBindingHash, requestBindingHash, StringComparison.Ordinal);

        if (!match)
        {
            _logger.LogWarning(
                "Token binding hash mismatch: token={TokenTbh}, request={RequestTbh}",
                tokenBindingHash, requestBindingHash);
        }

        return match;
    }
}
