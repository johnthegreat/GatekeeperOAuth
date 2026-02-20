namespace Gatekeeper.Core.Models;

/// <summary>
/// Join entity linking a user to a group.
/// </summary>
public sealed class GroupMember
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the group.</summary>
    public Guid GroupId { get; set; }

    /// <summary>FK to the user.</summary>
    public Guid UserId { get; set; }

    /// <summary>When the user joined this group.</summary>
    public DateTimeOffset JoinedAt { get; set; }

    /// <summary>Navigation to group.</summary>
    public Group Group { get; set; } = null!;

    /// <summary>Navigation to user.</summary>
    public User User { get; set; } = null!;
}
