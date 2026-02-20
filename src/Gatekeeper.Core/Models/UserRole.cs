namespace Gatekeeper.Core.Models;

/// <summary>
/// Associates a user with a role for RBAC.
/// </summary>
public sealed class UserRole
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the user.</summary>
    public Guid UserId { get; set; }

    /// <summary>FK to the role.</summary>
    public Guid RoleId { get; set; }

    /// <summary>Timestamp when the role was assigned to the user.</summary>
    public DateTimeOffset AssignedAt { get; set; }

    /// <summary>Navigation to user.</summary>
    public User User { get; set; } = null!;

    /// <summary>Navigation to role.</summary>
    public Role Role { get; set; } = null!;
}
