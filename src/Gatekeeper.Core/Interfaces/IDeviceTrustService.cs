namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Evaluates device posture data against configured policies to determine
/// whether a device meets the trust requirements for access.
/// </summary>
public interface IDeviceTrustService
{
    /// <summary>
    /// Records a device posture submission and evaluates it against the tenant's policies.
    /// </summary>
    /// <param name="userId">The user associated with the device.</param>
    /// <param name="posture">The submitted device posture data.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The evaluation result indicating whether the device is trusted.</returns>
    Task<DevicePostureEvaluation> EvaluatePostureAsync(
        Guid userId,
        DevicePostureData posture,
        CancellationToken ct);

    /// <summary>
    /// Gets the current posture policies for the specified tenant.
    /// </summary>
    /// <param name="tenantId">Tenant identifier.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The active posture policies.</returns>
    Task<IReadOnlyList<DevicePosturePolicy>> GetPoliciesAsync(
        Guid tenantId,
        CancellationToken ct);

    /// <summary>
    /// Creates or updates a device posture policy.
    /// </summary>
    /// <param name="tenantId">Tenant identifier.</param>
    /// <param name="policy">The policy to save.</param>
    /// <param name="ct">Cancellation token.</param>
    Task SavePolicyAsync(
        Guid tenantId,
        DevicePosturePolicy policy,
        CancellationToken ct);
}

/// <summary>
/// Device posture data submitted by the client during authentication.
/// </summary>
/// <param name="OsType">Operating system type (e.g., "Windows", "macOS", "iOS", "Android").</param>
/// <param name="OsVersion">Operating system version string.</param>
/// <param name="IsManaged">Whether the device is enrolled in an MDM/EMM solution.</param>
/// <param name="IsEncrypted">Whether full-disk encryption is enabled.</param>
/// <param name="IsJailbroken">Whether the device is jailbroken or rooted.</param>
/// <param name="ComplianceState">Optional MDM compliance state string.</param>
/// <param name="FirewallEnabled">Whether the device firewall is enabled.</param>
/// <param name="AntivirusEnabled">Whether antivirus/endpoint protection is active.</param>
public sealed record DevicePostureData(
    string OsType,
    string OsVersion,
    bool IsManaged,
    bool IsEncrypted,
    bool IsJailbroken,
    string? ComplianceState,
    bool? FirewallEnabled,
    bool? AntivirusEnabled);

/// <summary>
/// Result of evaluating a device's posture against configured policies.
/// </summary>
/// <param name="Trusted">Whether the device meets all required posture conditions.</param>
/// <param name="Violations">List of policy violations found.</param>
/// <param name="EvaluatedAt">UTC timestamp of the evaluation.</param>
public sealed record DevicePostureEvaluation(
    bool Trusted,
    IReadOnlyList<string> Violations,
    DateTimeOffset EvaluatedAt);

/// <summary>
/// Defines a device posture requirement that must be satisfied for access.
/// </summary>
/// <param name="Id">Policy identifier.</param>
/// <param name="Name">Human-readable policy name.</param>
/// <param name="RequireEncryption">Whether full-disk encryption is required.</param>
/// <param name="RequireManaged">Whether MDM enrollment is required.</param>
/// <param name="BlockJailbroken">Whether jailbroken/rooted devices are blocked.</param>
/// <param name="AllowedOsTypes">Allowed operating system types (empty = all allowed).</param>
/// <param name="MinOsVersion">Minimum OS version required (optional).</param>
/// <param name="RequireFirewall">Whether firewall must be enabled.</param>
/// <param name="RequireAntivirus">Whether antivirus must be active.</param>
public sealed record DevicePosturePolicy(
    Guid Id,
    string Name,
    bool RequireEncryption,
    bool RequireManaged,
    bool BlockJailbroken,
    IReadOnlyList<string> AllowedOsTypes,
    string? MinOsVersion,
    bool RequireFirewall,
    bool RequireAntivirus);
