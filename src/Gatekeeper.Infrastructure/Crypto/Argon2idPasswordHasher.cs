using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Interfaces;
using Konscious.Security.Cryptography;

namespace Gatekeeper.Infrastructure.Crypto;

/// <summary>
/// Argon2id password hasher per OWASP 2024 recommendations.
/// Stores hashes in PHC string format: <c>$argon2id$v=19$m={kb},t={iter},p={par}${salt}${hash}</c>.
/// Also verifies legacy bcrypt hashes (prefix <c>$2</c>) for migration support.
/// </summary>
public sealed class Argon2idPasswordHasher : IPasswordHasher
{
    private const int SaltSizeBytes = 16;
    private const int HashSizeBytes = 32;
    private const string Prefix = "$argon2id$v=19$";

    private readonly int _memoryKB;
    private readonly int _iterations;
    private readonly int _parallelism;

    /// <summary>
    /// Initializes a new Argon2id hasher with the given parameters.
    /// </summary>
    /// <param name="memoryMB">Memory cost in megabytes (converted to KB internally).</param>
    /// <param name="iterations">Number of iterations (time cost).</param>
    /// <param name="parallelism">Degree of parallelism.</param>
    public Argon2idPasswordHasher(int memoryMB, int iterations, int parallelism)
    {
        _memoryKB = memoryMB * 1024;
        _iterations = iterations > 0 ? iterations : 3;
        _parallelism = parallelism > 0 ? parallelism : 4;
    }

    /// <inheritdoc />
    public string AlgorithmName => "argon2id";

    /// <inheritdoc />
    public string HashPassword(string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        byte[] hash = ComputeArgon2id(password, salt, _memoryKB, _iterations, _parallelism);

        // PHC string format (base64 without padding per Argon2 spec).
        string saltB64 = Base64NoPadding(salt);
        string hashB64 = Base64NoPadding(hash);

        return $"$argon2id$v=19$m={_memoryKB},t={_iterations},p={_parallelism}${saltB64}${hashB64}";
    }

    /// <inheritdoc />
    public bool VerifyPassword(string password, string hashedPassword)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        ArgumentException.ThrowIfNullOrEmpty(hashedPassword);

        // Detect bcrypt hashes for legacy migration.
        if (hashedPassword.StartsWith("$2", StringComparison.Ordinal))
            return BCrypt.Net.BCrypt.Verify(password, hashedPassword);

        if (!hashedPassword.StartsWith(Prefix, StringComparison.Ordinal))
            return false;

        if (!TryParsePhcHash(hashedPassword, out int memoryKB, out int iterations,
                out int parallelism, out byte[]? salt, out byte[]? expectedHash))
            return false;

        byte[] computedHash = ComputeArgon2id(password, salt!, memoryKB, iterations, parallelism);

        return CryptographicOperations.FixedTimeEquals(computedHash, expectedHash!);
    }

    /// <inheritdoc />
    public bool NeedsRehash(string hashedPassword)
    {
        ArgumentException.ThrowIfNullOrEmpty(hashedPassword);

        // Any non-argon2id hash needs rehash (bcrypt migration, unknown formats).
        if (!hashedPassword.StartsWith(Prefix, StringComparison.Ordinal))
            return true;

        if (!TryParsePhcHash(hashedPassword, out int memoryKB, out int iterations,
                out int parallelism, out _, out _))
            return true;

        // Rehash if parameters have been upgraded.
        return memoryKB != _memoryKB || iterations != _iterations || parallelism != _parallelism;
    }

    // ── Private helpers ────────────────────────────────────────────

    private static byte[] ComputeArgon2id(
        string password, byte[] salt, int memoryKB, int iterations, int parallelism)
    {
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            // Wrap in Task.Run to prevent thread pool starvation. The Konscious
            // library schedules Argon2 lanes on the thread pool internally; blocking
            // the caller directly via .GetAwaiter().GetResult() can deadlock when the
            // pool is constrained (see Konscious issue #22). Task.Run ensures the
            // async continuation can reuse the yielded thread.
            return Task.Run(async () =>
            {
                using var argon2 = new Argon2id(passwordBytes);
                argon2.Salt = salt;
                argon2.MemorySize = memoryKB;
                argon2.Iterations = iterations;
                argon2.DegreeOfParallelism = parallelism;
                return await argon2.GetBytesAsync(HashSizeBytes).ConfigureAwait(false);
            }).GetAwaiter().GetResult();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    private static bool TryParsePhcHash(
        string hash,
        out int memoryKB, out int iterations, out int parallelism,
        out byte[]? salt, out byte[]? hashBytes)
    {
        memoryKB = 0;
        iterations = 0;
        parallelism = 0;
        salt = null;
        hashBytes = null;

        // Format: $argon2id$v=19$m={kb},t={iter},p={par}${salt}${hash}
        // Split on '$': ["", "argon2id", "v=19", "m=...,t=...,p=...", "{salt}", "{hash}"]
        string[] parts = hash.Split('$');
        if (parts.Length != 6)
            return false;

        // Parse parameters: "m=65536,t=3,p=4"
        string[] paramParts = parts[3].Split(',');
        if (paramParts.Length != 3)
            return false;

        foreach (string param in paramParts)
        {
            if (param.StartsWith("m=", StringComparison.Ordinal))
            {
                if (!int.TryParse(param.AsSpan(2), out memoryKB)) return false;
            }
            else if (param.StartsWith("t=", StringComparison.Ordinal))
            {
                if (!int.TryParse(param.AsSpan(2), out iterations)) return false;
            }
            else if (param.StartsWith("p=", StringComparison.Ordinal))
            {
                if (!int.TryParse(param.AsSpan(2), out parallelism)) return false;
            }
        }

        salt = Base64NoPaddingDecode(parts[4]);
        hashBytes = Base64NoPaddingDecode(parts[5]);

        return salt.Length > 0 && hashBytes.Length > 0;
    }

    private static string Base64NoPadding(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=');

    private static byte[] Base64NoPaddingDecode(string text)
    {
        // Re-add padding for standard base64 decode.
        int mod = text.Length % 4;
        if (mod == 2) text += "==";
        else if (mod == 3) text += "=";
        return Convert.FromBase64String(text);
    }
}
