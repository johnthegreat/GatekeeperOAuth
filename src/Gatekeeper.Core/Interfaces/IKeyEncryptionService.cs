namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Encrypts and decrypts signing key material at rest using authenticated encryption.
/// </summary>
public interface IKeyEncryptionService
{
    /// <summary>
    /// Encrypts plaintext key material. Returns a formatted ciphertext string
    /// containing version, IV, ciphertext, and authentication tag.
    /// </summary>
    string Encrypt(byte[] plaintext);

    /// <summary>
    /// Decrypts a formatted ciphertext string back to plaintext key material.
    /// Throws <see cref="System.Security.Cryptography.CryptographicException"/> if
    /// the format is invalid or authentication fails.
    /// </summary>
    byte[] Decrypt(string ciphertext);
}
