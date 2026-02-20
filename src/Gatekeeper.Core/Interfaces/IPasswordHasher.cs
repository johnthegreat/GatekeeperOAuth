namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Pluggable password hashing. Default implementation: Argon2id.
/// </summary>
public interface IPasswordHasher
{
    /// <summary>
    /// Name of the hashing algorithm (e.g. "argon2id", "bcrypt").
    /// </summary>
    string AlgorithmName { get; }

    /// <summary>
    /// Hashes a plaintext password.
    /// </summary>
    string HashPassword(string password);

    /// <summary>
    /// Verifies a plaintext password against a stored hash.
    /// </summary>
    bool VerifyPassword(string password, string hashedPassword);

    /// <summary>
    /// Checks whether the hash needs to be re-computed (e.g. algorithm upgrade, parameter change).
    /// </summary>
    bool NeedsRehash(string hashedPassword);
}
