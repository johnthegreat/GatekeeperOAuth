namespace Gatekeeper.Core.Models;

/// <summary>
/// A permission assigned to a role.
/// </summary>
public sealed class RolePermission
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the owning role.</summary>
    public Guid RoleId { get; set; }

    /// <summary>Permission string (e.g. "users:read", "clients:write").</summary>
    public string Permission { get; set; } = string.Empty;

    /// <summary>Timestamp when this permission was assigned.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to owning role.</summary>
    public Role Role { get; set; } = null!;
}
