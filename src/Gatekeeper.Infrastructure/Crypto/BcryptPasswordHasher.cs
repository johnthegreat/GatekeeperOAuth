using Gatekeeper.Core.Interfaces;

namespace Gatekeeper.Infrastructure.Crypto;

/// <summary>
/// Bcrypt password hasher for legacy password migration support.
/// Uses BCrypt.Net-Next with a configurable work factor (default 12).
/// New deployments should use <see cref="Argon2idPasswordHasher"/> instead.
/// </summary>
public sealed class BcryptPasswordHasher : IPasswordHasher
{
    private readonly int _workFactor;

    /// <summary>
    /// Initializes a new bcrypt hasher.
    /// </summary>
    /// <param name="workFactor">Bcrypt cost factor (default 12, range 4–31).</param>
    public BcryptPasswordHasher(int workFactor = 12)
    {
        _workFactor = Math.Clamp(workFactor, 4, 31);
    }

    /// <inheritdoc />
    public string AlgorithmName => "bcrypt";

    /// <inheritdoc />
    public string HashPassword(string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);

        return BCrypt.Net.BCrypt.HashPassword(password, _workFactor);
    }

    /// <inheritdoc />
    public bool VerifyPassword(string password, string hashedPassword)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        ArgumentException.ThrowIfNullOrEmpty(hashedPassword);

        if (!hashedPassword.StartsWith("$2", StringComparison.Ordinal))
            return false;

        // BCrypt.Net.Verify uses constant-time comparison internally.
        return BCrypt.Net.BCrypt.Verify(password, hashedPassword);
    }

    /// <inheritdoc />
    public bool NeedsRehash(string hashedPassword)
    {
        ArgumentException.ThrowIfNullOrEmpty(hashedPassword);

        if (!hashedPassword.StartsWith("$2", StringComparison.Ordinal))
            return true;

        // Parse cost factor from hash: $2a$12$...
        string[] parts = hashedPassword.Split('$');
        if (parts.Length < 4 || !int.TryParse(parts[2], out int storedCost))
            return true;

        return storedCost != _workFactor;
    }
}
