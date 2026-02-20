using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Crypto;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// EF Core-backed device code store (RFC 8628).
/// Device codes are stored as SHA-256 hashes; plaintext returned on creation only.
/// User codes are short alphanumeric codes (e.g., "WDJB-MJHT") stored in plaintext.
/// </summary>
public sealed class DeviceCodeStore : IDeviceCodeStore
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<DeviceCodeStore> _logger;

    // Character set for user code generation (excludes ambiguous characters: 0, O, I, 1, L)
    private const string UserCodeChars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    public DeviceCodeStore(GatekeeperDbContext db, ILogger<DeviceCodeStore> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<(string DeviceCode, string UserCode)> CreateAsync(DeviceCode deviceCode, CancellationToken ct)
    {
        // Generate device_code (long, secure token)
        byte[] randomBytes = RandomNumberGenerator.GetBytes(32);
        string plaintext = Base64UrlHelper.Encode(randomBytes);
        string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(plaintext)));

        // Generate user_code (short, human-friendly code)
        string userCode = GenerateUserCode();

        // Ensure user code uniqueness (rare collision, but check anyway)
        while (await _db.DeviceCodes.AnyAsync(dc => dc.UserCode == userCode, ct))
        {
            userCode = GenerateUserCode();
        }

        deviceCode.Id = Guid.NewGuid();
        deviceCode.DeviceCodeHash = hash;
        deviceCode.UserCode = userCode;
        deviceCode.Status = DeviceCodeStatus.Pending;
        deviceCode.CreatedAt = DateTimeOffset.UtcNow;

        _db.DeviceCodes.Add(deviceCode);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created device code for client {ClientId}, user_code: {UserCode}",
            deviceCode.ClientId, userCode);

        return (plaintext, userCode);
    }

    /// <inheritdoc />
    public async Task<DeviceCode?> GetByDeviceCodeHashAsync(string deviceCodeHash, CancellationToken ct)
    {
        return await _db.DeviceCodes
            .Include(dc => dc.Client)
                .ThenInclude(c => c.RedirectUris)
            .Include(dc => dc.User)
            .FirstOrDefaultAsync(dc => dc.DeviceCodeHash == deviceCodeHash, ct);
    }

    /// <inheritdoc />
    public async Task<DeviceCode?> GetByUserCodeAsync(string userCode, CancellationToken ct)
    {
        return await _db.DeviceCodes
            .Include(dc => dc.Client)
            .Include(dc => dc.User)
            .FirstOrDefaultAsync(dc => dc.UserCode == userCode, ct);
    }

    /// <inheritdoc />
    public async Task AuthorizeAsync(Guid deviceCodeId, Guid userId, CancellationToken ct)
    {
        DeviceCode? deviceCode = await _db.DeviceCodes.FindAsync(new object[] { deviceCodeId }, ct);
        if (deviceCode == null)
        {
            _logger.LogWarning("Attempted to authorize non-existent device code {DeviceCodeId}", deviceCodeId);
            return;
        }

        deviceCode.UserId = userId;
        deviceCode.Status = DeviceCodeStatus.Authorized;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Device code {UserCode} authorized by user {UserId}",
            deviceCode.UserCode, userId);
    }

    /// <inheritdoc />
    public async Task DenyAsync(Guid deviceCodeId, CancellationToken ct)
    {
        DeviceCode? deviceCode = await _db.DeviceCodes.FindAsync(new object[] { deviceCodeId }, ct);
        if (deviceCode == null)
        {
            _logger.LogWarning("Attempted to deny non-existent device code {DeviceCodeId}", deviceCodeId);
            return;
        }

        deviceCode.Status = DeviceCodeStatus.Denied;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Device code {UserCode} denied by user", deviceCode.UserCode);
    }

    /// <inheritdoc />
    public async Task<bool> ConsumeAsync(string deviceCodeHash, CancellationToken ct)
    {
        var deviceCodes = await _db.DeviceCodes
            .Where(dc => dc.DeviceCodeHash == deviceCodeHash
                && dc.Status == DeviceCodeStatus.Authorized
                && dc.ExpiresAt > DateTimeOffset.UtcNow)
            .ToListAsync(ct);

        if (!deviceCodes.Any())
            return false;

        // Mark all matching codes as used (should only be one)
        foreach (var code in deviceCodes)
        {
            code.Status = DeviceCodeStatus.Expired; // Reusing Expired status for consumed codes
        }

        await _db.SaveChangesAsync(ct);
        return true;
    }

    /// <inheritdoc />
    public async Task UpdateLastPolledAsync(Guid deviceCodeId, CancellationToken ct)
    {
        DeviceCode? deviceCode = await _db.DeviceCodes.FindAsync(new object[] { deviceCodeId }, ct);
        if (deviceCode == null)
            return;

        deviceCode.LastPolledAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);
    }

    /// <inheritdoc />
    public async Task<int> RemoveExpiredAsync(CancellationToken ct)
    {
        var expired = await _db.DeviceCodes
            .Where(dc => dc.ExpiresAt < DateTimeOffset.UtcNow)
            .ToListAsync(ct);

        _db.DeviceCodes.RemoveRange(expired);
        await _db.SaveChangesAsync(ct);
        int deleted = expired.Count;

        if (deleted > 0)
            _logger.LogInformation("Removed {Count} expired device codes", deleted);

        return deleted;
    }

    /// <summary>
    /// Generates a random 8-character user code formatted as "XXXX-XXXX".
    /// Uses character set excluding ambiguous characters (0, O, I, 1, L).
    /// </summary>
    private static string GenerateUserCode()
    {
        var chars = new char[8];
        for (int i = 0; i < chars.Length; i++)
        {
            chars[i] = UserCodeChars[RandomNumberGenerator.GetInt32(UserCodeChars.Length)];
        }

        // Format as XXXX-XXXX for readability
        return $"{new string(chars, 0, 4)}-{new string(chars, 4, 4)}";
    }
}
