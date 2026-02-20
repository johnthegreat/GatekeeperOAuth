namespace Gatekeeper.Core.Models;

/// <summary>
/// Defines a context-aware access policy (BeyondCorp model) that evaluates
/// multiple signals: device trust, user risk, network location, and time.
/// </summary>
public sealed class BeyondCorpAccessPolicy
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this policy belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Human-readable policy name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Policy description.</summary>
    public string? Description { get; set; }

    /// <summary>Target resource or service mesh service name (wildcard supported).</summary>
    public string TargetService { get; set; } = string.Empty;

    /// <summary>Minimum required device trust level (0-100, 0 = no requirement).</summary>
    public int MinDeviceTrustScore { get; set; }

    /// <summary>Maximum allowed user risk score (0-100, 100 = allow any risk).</summary>
    public int MaxUserRiskScore { get; set; } = 100;

    /// <summary>Comma-separated allowed network CIDRs (empty = any network).</summary>
    public string? AllowedNetworks { get; set; }

    /// <summary>Comma-separated allowed time windows in cron format (empty = any time).</summary>
    public string? AllowedTimeWindows { get; set; }

    /// <summary>Whether MFA is required for this policy.</summary>
    public bool RequireMfa { get; set; }

    /// <summary>Whether the policy is active.</summary>
    public bool IsActive { get; set; } = true;

    /// <summary>Priority for evaluation order (lower = higher priority).</summary>
    public int Priority { get; set; }

    /// <summary>Default action when no signals match (Allow or Deny).</summary>
    public string DefaultAction { get; set; } = "Deny";

    /// <summary>When this policy was created.</summary>
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>When this policy was last modified.</summary>
    public DateTimeOffset? UpdatedAt { get; set; }
}
