namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a user group for group-based access control.
/// </summary>
public sealed class Group
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this group belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Group name.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Human-readable display name.</summary>
    public string? DisplayName { get; set; }

    /// <summary>Optional description.</summary>
    public string? Description { get; set; }

    /// <summary>Whether this group is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>Whether membership in this group is determined dynamically by a rule.</summary>
    public bool IsDynamic { get; set; }

    /// <summary>
    /// JSON-encoded membership rule evaluated against user attributes.
    /// Only applicable when <see cref="IsDynamic"/> is <c>true</c>.
    /// Supported format: <c>{"attribute":"department","operator":"equals","value":"Engineering"}</c>
    /// Supported operators: equals, not_equals, contains, starts_with, in.
    /// </summary>
    public string? MembershipRule { get; set; }

    /// <summary>Timestamp when the group was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when the group was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;

    /// <summary>Members of this group.</summary>
    public List<GroupMember> Members { get; set; } = [];
}
