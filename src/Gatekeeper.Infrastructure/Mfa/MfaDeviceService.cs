using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Mfa;

/// <summary>
/// Manages MFA device memory (trusted devices).
/// </summary>
public sealed class MfaDeviceService : IMfaDeviceService
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<MfaDeviceService> _logger;

    public MfaDeviceService(
        GatekeeperDbContext db,
        ILogger<MfaDeviceService> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task RememberDeviceAsync(
        Guid userId,
        string deviceFingerprint,
        string? userAgent,
        string? ipAddress,
        int gracePeriodDays,
        CancellationToken ct)
    {
        // Check if device is already remembered
        MfaRememberDevice? existing = await _db.MfaRememberDevices
            .Where(d => d.UserId == userId && d.DeviceFingerprint == deviceFingerprint)
            .FirstOrDefaultAsync(ct);

        if (existing is not null)
        {
            // Update expiry
            existing.ExpiresAt = DateTimeOffset.UtcNow.AddDays(gracePeriodDays);
            await _db.SaveChangesAsync(ct);
            _logger.LogDebug("Updated MFA device memory for user {UserId}, device {DeviceFingerprint}", userId, deviceFingerprint);
        }
        else
        {
            // Create new remembered device
            var device = new MfaRememberDevice
            {
                Id = Guid.NewGuid(),
                UserId = userId,
                DeviceFingerprint = deviceFingerprint,
                UserAgent = userAgent,
                IpAddress = ipAddress,
                ExpiresAt = DateTimeOffset.UtcNow.AddDays(gracePeriodDays),
                CreatedAt = DateTimeOffset.UtcNow
            };

            _db.MfaRememberDevices.Add(device);
            await _db.SaveChangesAsync(ct);
            _logger.LogInformation("Remembered MFA device for user {UserId}, device {DeviceFingerprint}", userId, deviceFingerprint);
        }
    }

    /// <inheritdoc />
    public async Task<bool> IsDeviceRememberedAsync(
        Guid userId,
        string deviceFingerprint,
        CancellationToken ct)
    {
        MfaRememberDevice? device = await _db.MfaRememberDevices
            .Where(d => d.UserId == userId && d.DeviceFingerprint == deviceFingerprint)
            .Where(d => d.ExpiresAt > DateTimeOffset.UtcNow)
            .FirstOrDefaultAsync(ct);

        return device is not null;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<MfaRememberDevice>> ListDevicesAsync(
        Guid userId,
        CancellationToken ct)
    {
        return await _db.MfaRememberDevices
            .Where(d => d.UserId == userId)
            .OrderByDescending(d => d.CreatedAt)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task ForgetDeviceAsync(Guid deviceId, CancellationToken ct)
    {
        MfaRememberDevice? device = await _db.MfaRememberDevices
            .Where(d => d.Id == deviceId)
            .FirstOrDefaultAsync(ct);

        if (device is not null)
        {
            _db.MfaRememberDevices.Remove(device);
            await _db.SaveChangesAsync(ct);
            _logger.LogInformation("Forgot MFA device {DeviceId} for user {UserId}", deviceId, device.UserId);
        }
    }

    /// <inheritdoc />
    public async Task ForgetAllDevicesAsync(Guid userId, CancellationToken ct)
    {
        // Use entity tracking approach for InMemory EF Core compatibility
        List<MfaRememberDevice> devices = await _db.MfaRememberDevices
            .Where(d => d.UserId == userId)
            .ToListAsync(ct);

        if (devices.Count > 0)
        {
            _db.MfaRememberDevices.RemoveRange(devices);
            await _db.SaveChangesAsync(ct);
            _logger.LogInformation("Forgot all {Count} MFA devices for user {UserId}", devices.Count, userId);
        }
    }
}
