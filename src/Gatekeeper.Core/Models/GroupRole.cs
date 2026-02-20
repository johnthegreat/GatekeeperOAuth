namespace Gatekeeper.Core.Models;

/// <summary>
/// Associates a group with a role for RBAC.
/// </summary>
public sealed class GroupRole
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the group.</summary>
    public Guid GroupId { get; set; }

    /// <summary>FK to the role.</summary>
    public Guid RoleId { get; set; }

    /// <summary>Timestamp when the role was assigned to the group.</summary>
    public DateTimeOffset AssignedAt { get; set; }

    /// <summary>Navigation to group.</summary>
    public Group Group { get; set; } = null!;

    /// <summary>Navigation to role.</summary>
    public Role Role { get; set; } = null!;
}
