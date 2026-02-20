namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents an organization within a tenant.
/// </summary>
public sealed class Organization
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this organization belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Organization name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>URL-friendly slug for the organization.</summary>
    public string Slug { get; set; } = string.Empty;

    /// <summary>Optional description of the organization.</summary>
    public string? Description { get; set; }

    /// <summary>Whether this organization is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>JSON blob containing organization-specific settings.</summary>
    public string? Settings { get; set; }

    /// <summary>Timestamp when the organization was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when the organization was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;

    /// <summary>Optional reference to the parent organization (for hierarchical orgs).</summary>
    public Guid? ParentOrganizationId { get; set; }

    /// <summary>Navigation to the parent organization.</summary>
    public Organization? ParentOrganization { get; set; }

    /// <summary>Child organizations nested under this organization.</summary>
    public List<Organization> ChildOrganizations { get; set; } = [];

    /// <summary>Optional custom domain associated with this organization.</summary>
    public string? CustomDomain { get; set; }

    /// <summary>Optional URL for the organization's logo image.</summary>
    public string? LogoUrl { get; set; }

    /// <summary>Members of this organization.</summary>
    public List<OrganizationMember> Members { get; set; } = [];

    /// <summary>Custom domains registered for this organization.</summary>
    public List<CustomDomain> CustomDomains { get; set; } = [];
}
