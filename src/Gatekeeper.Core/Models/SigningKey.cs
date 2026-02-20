using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Cryptographic signing key for JWT tokens. Global (not tenant-scoped).
/// Private key material is encrypted at rest with AES-256-GCM.
/// </summary>
public sealed class SigningKey
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>JWK "kid" value.</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>Signing algorithm (ES256 or RS256).</summary>
    public SigningAlgorithm Algorithm { get; set; }

    /// <summary>Public key in PEM or JWK JSON format.</summary>
    public string PublicKey { get; set; } = string.Empty;

    /// <summary>AES-256-GCM encrypted private key material.</summary>
    public string EncryptedPrivateKey { get; set; } = string.Empty;

    /// <summary>Current key status (Active, Rotated, Revoked).</summary>
    public SigningKeyStatus Status { get; set; }

    /// <summary>When this key was activated.</summary>
    public DateTimeOffset ActivatedAt { get; set; }

    /// <summary>When this key was rotated out (replaced by a new key).</summary>
    public DateTimeOffset? RotatedAt { get; set; }

    /// <summary>When this key was revoked.</summary>
    public DateTimeOffset? RevokedAt { get; set; }

    /// <summary>When this key expires.</summary>
    public DateTimeOffset? ExpiresAt { get; set; }

    /// <summary>Timestamp when the key was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }
}
