namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a named feature flag that can be toggled at runtime without redeployment.
/// Flags may be global (null TenantId) or scoped to a specific tenant.
/// Rollout percentage allows gradual, deterministic activation based on a hashed context key.
/// </summary>
public sealed class FeatureFlag
{
    /// <summary>Unique database identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>
    /// Unique string key for the flag (e.g., "webauthn.enabled", "dpop.required").
    /// Keys use dot-notation lowercase namespacing by convention.
    /// </summary>
    public string Key { get; set; } = string.Empty;

    /// <summary>
    /// Whether the feature is currently enabled.
    /// When <see cref="RolloutPercentage"/> is set, this field acts as a master switch;
    /// the flag must be enabled here AND pass the rollout check.
    /// </summary>
    public bool IsEnabled { get; set; }

    /// <summary>
    /// Tenant this flag is scoped to.
    /// Null means the flag is global and applies to all tenants unless overridden by a tenant-specific record.
    /// </summary>
    public Guid? TenantId { get; set; }

    /// <summary>
    /// Optional gradual rollout percentage (0–100).
    /// When set, the flag is enabled only for context keys whose deterministic hash falls within this percentage.
    /// Null means no rollout gating — the flag is either fully on or fully off.
    /// </summary>
    public int? RolloutPercentage { get; set; }

    /// <summary>Human-readable description of what enabling this flag affects.</summary>
    public string? Description { get; set; }

    /// <summary>Timestamp when this flag was first created.</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>Timestamp when this flag was last modified. Null if never updated after creation.</summary>
    public DateTime? UpdatedAt { get; set; }
}
