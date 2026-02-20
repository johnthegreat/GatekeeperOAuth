using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Storage abstraction for device codes (RFC 8628).
/// Manages device_code and user_code for device authorization flow.
/// </summary>
public interface IDeviceCodeStore
{
    /// <summary>
    /// Creates a new device code with generated device_code and user_code.
    /// Returns tuple of (plaintext device_code, user_code).
    /// </summary>
    Task<(string DeviceCode, string UserCode)> CreateAsync(DeviceCode deviceCode, CancellationToken ct);

    /// <summary>Retrieves a device code by its SHA-256 hash.</summary>
    Task<DeviceCode?> GetByDeviceCodeHashAsync(string deviceCodeHash, CancellationToken ct);

    /// <summary>Retrieves a device code by the user-facing user_code (for verification UI).</summary>
    Task<DeviceCode?> GetByUserCodeAsync(string userCode, CancellationToken ct);

    /// <summary>Marks a device code as authorized by the user.</summary>
    Task AuthorizeAsync(Guid deviceCodeId, Guid userId, CancellationToken ct);

    /// <summary>Marks a device code as denied by the user.</summary>
    Task DenyAsync(Guid deviceCodeId, CancellationToken ct);

    /// <summary>
    /// Atomically consumes a device code (single-use enforcement).
    /// Returns true if successfully consumed, false if already used.
    /// </summary>
    Task<bool> ConsumeAsync(string deviceCodeHash, CancellationToken ct);

    /// <summary>Updates the last polled timestamp (for slow_down detection).</summary>
    Task UpdateLastPolledAsync(Guid deviceCodeId, CancellationToken ct);

    /// <summary>Removes expired device codes. Returns the number removed.</summary>
    Task<int> RemoveExpiredAsync(CancellationToken ct);
}
