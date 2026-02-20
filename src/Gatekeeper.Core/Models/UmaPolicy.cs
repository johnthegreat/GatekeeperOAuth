namespace Gatekeeper.Core.Models;

/// <summary>
/// A UMA 2.0 sharing policy defined by the resource owner.
/// Controls who can access a resource and under what conditions.
/// </summary>
public sealed class UmaPolicy
{
    /// <summary>Unique policy identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant scope.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Resource this policy applies to.</summary>
    public Guid ResourceId { get; set; }

    /// <summary>Human-readable policy name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Comma-separated scopes this policy grants.</summary>
    public string Scopes { get; set; } = string.Empty;

    /// <summary>JSON-encoded claimant conditions (e.g., {"sub":"user123"} or {"email":"*@example.com"}).</summary>
    public string? ClaimantConditionsJson { get; set; }

    /// <summary>When the policy was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>When the policy was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    // Navigation
    /// <summary>The resource this policy is attached to.</summary>
    public UmaResource? Resource { get; set; }
}
