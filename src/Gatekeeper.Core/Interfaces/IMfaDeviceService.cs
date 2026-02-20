using Gatekeeper.Core.Models;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages MFA device memory (trusted device / "remember me" functionality).
/// Allows users to skip MFA challenges on trusted devices for a configured grace period.
/// </summary>
public interface IMfaDeviceService
{
    /// <summary>
    /// Remembers a device for MFA, allowing the user to skip MFA challenges for a grace period.
    /// </summary>
    /// <param name="userId">User ID.</param>
    /// <param name="deviceFingerprint">Unique device identifier.</param>
    /// <param name="userAgent">Browser user agent string.</param>
    /// <param name="ipAddress">IP address.</param>
    /// <param name="gracePeriodDays">Number of days to remember the device.</param>
    /// <param name="ct">Cancellation token.</param>
    Task RememberDeviceAsync(
        Guid userId,
        string deviceFingerprint,
        string? userAgent,
        string? ipAddress,
        int gracePeriodDays,
        CancellationToken ct);

    /// <summary>
    /// Checks if a device is remembered (trusted) for MFA bypass.
    /// </summary>
    /// <param name="userId">User ID.</param>
    /// <param name="deviceFingerprint">Device identifier.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>True if device is remembered and not expired.</returns>
    Task<bool> IsDeviceRememberedAsync(
        Guid userId,
        string deviceFingerprint,
        CancellationToken ct);

    /// <summary>
    /// Lists all remembered devices for a user.
    /// </summary>
    /// <param name="userId">User ID.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>List of remembered devices.</returns>
    Task<IReadOnlyList<MfaRememberDevice>> ListDevicesAsync(
        Guid userId,
        CancellationToken ct);

    /// <summary>
    /// Forgets (removes) a specific device.
    /// </summary>
    /// <param name="deviceId">Device record ID.</param>
    /// <param name="ct">Cancellation token.</param>
    Task ForgetDeviceAsync(Guid deviceId, CancellationToken ct);

    /// <summary>
    /// Forgets all devices for a user.
    /// </summary>
    /// <param name="userId">User ID.</param>
    /// <param name="ct">Cancellation token.</param>
    Task ForgetAllDevicesAsync(Guid userId, CancellationToken ct);
}
