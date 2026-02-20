namespace Gatekeeper.Core.Models;

/// <summary>
/// Defines data residency requirements for a tenant, restricting which regions
/// may store and process tenant data.
/// </summary>
public sealed class DataResidencyPolicy
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this policy applies to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Primary region where data must reside.</summary>
    public DataResidencyRegion PrimaryRegion { get; set; }

    /// <summary>Allowed regions for replication (comma-separated).</summary>
    public string AllowedRegions { get; set; } = string.Empty;

    /// <summary>Blocked regions where data must never be stored (comma-separated).</summary>
    public string BlockedRegions { get; set; } = string.Empty;

    /// <summary>Whether to enforce strict data residency (reject requests from non-allowed regions).</summary>
    public bool EnforceStrict { get; set; }

    /// <summary>Whether this policy is active.</summary>
    public bool IsActive { get; set; } = true;

    /// <summary>When this policy was created.</summary>
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>When this policy was last updated.</summary>
    public DateTimeOffset? UpdatedAt { get; set; }
}
