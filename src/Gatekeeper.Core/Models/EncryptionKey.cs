namespace Gatekeeper.Core.Models;

/// <summary>
/// Cryptographic encryption key for JWE token encryption per RFC 7516.
/// Private key material is encrypted at rest with AES-256-GCM.
/// </summary>
public sealed class EncryptionKey
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this key belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Key management algorithm (e.g., "RSA-OAEP", "ECDH-ES", "A256KW").</summary>
    public string Algorithm { get; set; } = string.Empty;

    /// <summary>JWK "kid" value.</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>AES-256-GCM encrypted private key material.</summary>
    public string EncryptedPrivateKey { get; set; } = string.Empty;

    /// <summary>Public key in JWK JSON format.</summary>
    public string PublicKey { get; set; } = string.Empty;

    /// <summary>Whether this key is currently active for encryption.</summary>
    public bool IsActive { get; set; }

    /// <summary>Timestamp when the key was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when this key was rotated out (replaced by a new key).</summary>
    public DateTimeOffset? RotatedAt { get; set; }

    /// <summary>Timestamp when this key expires.</summary>
    public DateTimeOffset? ExpiresAt { get; set; }
}
