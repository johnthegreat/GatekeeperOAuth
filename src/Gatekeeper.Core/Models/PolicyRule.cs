using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents an individual policy rule within a <see cref="PolicySet"/>.
/// Each rule defines conditions to match and an effect (Allow/Deny) when matched.
/// </summary>
public sealed class PolicyRule
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this policy rule belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Human-readable name for this rule.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Optional description of what this rule does.</summary>
    public string? Description { get; set; }

    /// <summary>The effect when this rule matches: Allow or Deny.</summary>
    public PolicyEffect Effect { get; set; }

    /// <summary>
    /// JSON array of conditions to evaluate.
    /// Format: [{"attribute":"subject.role","operator":"equals","value":"admin"}, ...]
    /// </summary>
    public string ConditionsJson { get; set; } = "[]";

    /// <summary>
    /// Priority of this rule (lower number = higher priority).
    /// Used for ordering within a policy set.
    /// </summary>
    public int Priority { get; set; }

    /// <summary>Whether this rule is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>FK to the owning policy set (optional; standalone rules are allowed).</summary>
    public Guid? PolicySetId { get; set; }

    /// <summary>Timestamp when the rule was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when the rule was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>Navigation to the owning policy set.</summary>
    public PolicySet? PolicySet { get; set; }
}
