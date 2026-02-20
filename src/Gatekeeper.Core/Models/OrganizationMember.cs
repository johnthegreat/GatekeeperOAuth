using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a user's membership in an organization.
/// </summary>
public sealed class OrganizationMember
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the organization.</summary>
    public Guid OrganizationId { get; set; }

    /// <summary>FK to the user.</summary>
    public Guid UserId { get; set; }

    /// <summary>Role of the user within the organization.</summary>
    public OrganizationMemberRole Role { get; set; }

    /// <summary>Timestamp when the user joined the organization.</summary>
    public DateTimeOffset JoinedAt { get; set; }

    /// <summary>Navigation to organization.</summary>
    public Organization Organization { get; set; } = null!;

    /// <summary>Navigation to user.</summary>
    public User User { get; set; } = null!;
}
