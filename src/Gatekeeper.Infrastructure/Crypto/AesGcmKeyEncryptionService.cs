using System.Security.Cryptography;
using Gatekeeper.Core.Interfaces;

namespace Gatekeeper.Infrastructure.Crypto;

/// <summary>
/// AES-256-GCM authenticated encryption for signing key material at rest.
/// Ciphertext format: <c>version:base64url(iv):base64url(ciphertext):base64url(tag)</c>.
/// </summary>
public sealed class AesGcmKeyEncryptionService : IKeyEncryptionService
{
    private const int IvSizeBytes = 12;
    private const int TagSizeBytes = 16;
    private const string CurrentVersion = "1";

    private readonly byte[] _kek;

    /// <summary>
    /// Initializes a new instance with the given key-encryption-key.
    /// </summary>
    /// <param name="keyEncryptionKey">
    /// A 32-byte AES-256 key. The array is defensively copied.
    /// </param>
    public AesGcmKeyEncryptionService(byte[] keyEncryptionKey)
    {
        ArgumentNullException.ThrowIfNull(keyEncryptionKey);

        if (keyEncryptionKey.Length != 32)
            throw new ArgumentException(
                $"Key encryption key must be exactly 32 bytes. Got {keyEncryptionKey.Length}.",
                nameof(keyEncryptionKey));

        _kek = (byte[])keyEncryptionKey.Clone();
    }

    /// <inheritdoc />
    public string Encrypt(byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);

        byte[] iv = new byte[IvSizeBytes];
        RandomNumberGenerator.Fill(iv);

        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[TagSizeBytes];

        using var aes = new AesGcm(_kek, TagSizeBytes);
        aes.Encrypt(iv, plaintext, ciphertext, tag);

        return $"{CurrentVersion}:{Base64UrlHelper.Encode(iv)}:{Base64UrlHelper.Encode(ciphertext)}:{Base64UrlHelper.Encode(tag)}";
    }

    /// <inheritdoc />
    public byte[] Decrypt(string encrypted)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(encrypted);

        string[] parts = encrypted.Split(':');
        if (parts.Length != 4)
            throw new CryptographicException(
                "Invalid encrypted key format: expected 4 colon-separated parts.");

        if (parts[0] != CurrentVersion)
            throw new CryptographicException(
                $"Unsupported encryption version: {parts[0]}. Expected {CurrentVersion}.");

        byte[] iv = Base64UrlHelper.Decode(parts[1]);
        byte[] ciphertext = Base64UrlHelper.Decode(parts[2]);
        byte[] tag = Base64UrlHelper.Decode(parts[3]);
        byte[] plaintext = new byte[ciphertext.Length];

        using var aes = new AesGcm(_kek, TagSizeBytes);
        aes.Decrypt(iv, ciphertext, tag, plaintext);

        return plaintext;
    }
}
