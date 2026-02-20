namespace Gatekeeper.Core.Models;

/// <summary>
/// Defines a PHI access policy enforcing the HIPAA minimum necessary rule.
/// Specifies which roles or users can access PHI for a given purpose.
/// </summary>
public sealed class PhiAccessPolicy
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant that owns this policy.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Human-readable name for this policy.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// The access purpose this policy governs (e.g., "Treatment", "Payment",
    /// "Operations", "Research", "EmergencyAccess").
    /// </summary>
    public string AllowedPurpose { get; set; } = string.Empty;

    /// <summary>
    /// Comma-separated list of role names permitted to access PHI for this purpose.
    /// Empty means no role-based restriction (all roles allowed for this purpose).
    /// </summary>
    public string AllowedRoles { get; set; } = string.Empty;

    /// <summary>
    /// Comma-separated list of resource ID patterns that this policy covers.
    /// Supports wildcard "*" for all resources. Empty means all resources.
    /// </summary>
    public string ResourcePattern { get; set; } = "*";

    /// <summary>Whether this policy is currently active.</summary>
    public bool IsActive { get; set; } = true;

    /// <summary>Timestamp when the policy was created.</summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>Timestamp when the policy was last updated.</summary>
    public DateTime UpdatedAt { get; set; }
}
