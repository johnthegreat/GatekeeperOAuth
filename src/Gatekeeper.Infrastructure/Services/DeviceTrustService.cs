using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Evaluates device posture data against configured policies. Policies are
/// stored in-memory per tenant (production deployments should back this
/// with a persistent store).
/// </summary>
public sealed class DeviceTrustService : IDeviceTrustService
{
    private readonly ILogger<DeviceTrustService> _logger;

    // In-memory policy store keyed by tenant ID.
    private static readonly Dictionary<Guid, List<DevicePosturePolicy>> PolicyStore = new();
    private static readonly object PolicyLock = new();

    /// <summary>
    /// Initializes a new instance of <see cref="DeviceTrustService"/>.
    /// </summary>
    public DeviceTrustService(ILogger<DeviceTrustService> logger)
    {
        _logger = logger;
    }

    /// <inheritdoc />
    public Task<DevicePostureEvaluation> EvaluatePostureAsync(
        Guid userId,
        DevicePostureData posture,
        CancellationToken ct)
    {
        // If no policies are configured, the device is trusted by default.
        List<DevicePosturePolicy> policies;
        lock (PolicyLock)
        {
            policies = PolicyStore.Values.SelectMany(p => p).ToList();
        }

        if (policies.Count == 0)
        {
            return Task.FromResult(new DevicePostureEvaluation(
                Trusted: true,
                Violations: [],
                EvaluatedAt: DateTimeOffset.UtcNow));
        }

        var violations = new List<string>();

        foreach (DevicePosturePolicy policy in policies)
        {
            if (policy.RequireEncryption && !posture.IsEncrypted)
                violations.Add($"[{policy.Name}] Full-disk encryption is required but not enabled.");

            if (policy.RequireManaged && !posture.IsManaged)
                violations.Add($"[{policy.Name}] Device must be enrolled in MDM.");

            if (policy.BlockJailbroken && posture.IsJailbroken)
                violations.Add($"[{policy.Name}] Jailbroken/rooted devices are blocked.");

            if (policy.AllowedOsTypes.Count > 0 &&
                !policy.AllowedOsTypes.Contains(posture.OsType, StringComparer.OrdinalIgnoreCase))
            {
                violations.Add($"[{policy.Name}] OS type '{posture.OsType}' is not in the allowed list.");
            }

            if (policy.MinOsVersion is not null &&
                string.Compare(posture.OsVersion, policy.MinOsVersion, StringComparison.OrdinalIgnoreCase) < 0)
            {
                violations.Add($"[{policy.Name}] OS version '{posture.OsVersion}' is below minimum '{policy.MinOsVersion}'.");
            }

            if (policy.RequireFirewall && posture.FirewallEnabled != true)
                violations.Add($"[{policy.Name}] Firewall must be enabled.");

            if (policy.RequireAntivirus && posture.AntivirusEnabled != true)
                violations.Add($"[{policy.Name}] Antivirus/endpoint protection must be active.");
        }

        bool trusted = violations.Count == 0;

        _logger.LogInformation(
            "Device posture evaluation for user {UserId}: trusted={Trusted}, violations={ViolationCount}",
            userId, trusted, violations.Count);

        return Task.FromResult(new DevicePostureEvaluation(
            Trusted: trusted,
            Violations: violations,
            EvaluatedAt: DateTimeOffset.UtcNow));
    }

    /// <inheritdoc />
    public Task<IReadOnlyList<DevicePosturePolicy>> GetPoliciesAsync(
        Guid tenantId,
        CancellationToken ct)
    {
        lock (PolicyLock)
        {
            if (PolicyStore.TryGetValue(tenantId, out List<DevicePosturePolicy>? policies))
                return Task.FromResult<IReadOnlyList<DevicePosturePolicy>>(policies.AsReadOnly());

            return Task.FromResult<IReadOnlyList<DevicePosturePolicy>>([]);
        }
    }

    /// <inheritdoc />
    public Task SavePolicyAsync(
        Guid tenantId,
        DevicePosturePolicy policy,
        CancellationToken ct)
    {
        lock (PolicyLock)
        {
            if (!PolicyStore.TryGetValue(tenantId, out List<DevicePosturePolicy>? policies))
            {
                policies = [];
                PolicyStore[tenantId] = policies;
            }

            // Replace existing policy with same ID, or add new.
            int idx = policies.FindIndex(p => p.Id == policy.Id);
            if (idx >= 0)
                policies[idx] = policy;
            else
                policies.Add(policy);
        }

        _logger.LogInformation("Saved device posture policy {PolicyId} for tenant {TenantId}", policy.Id, tenantId);
        return Task.CompletedTask;
    }
}
