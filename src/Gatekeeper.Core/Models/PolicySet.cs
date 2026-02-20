namespace Gatekeeper.Core.Models;

/// <summary>
/// A named collection of <see cref="PolicyRule"/> instances evaluated together
/// using a combining algorithm (DenyOverrides, AllowOverrides, or FirstApplicable).
/// </summary>
public sealed class PolicySet
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this policy set belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Human-readable name for this policy set.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Optional description of what this policy set governs.</summary>
    public string? Description { get; set; }

    /// <summary>
    /// Algorithm used to combine individual rule results.
    /// Supported values: "DenyOverrides", "AllowOverrides", "FirstApplicable".
    /// </summary>
    public string CombiningAlgorithm { get; set; } = "DenyOverrides";

    /// <summary>Whether this policy set is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>Timestamp when the policy set was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when the policy set was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>Rules belonging to this policy set.</summary>
    public List<PolicyRule> Rules { get; set; } = [];
}
