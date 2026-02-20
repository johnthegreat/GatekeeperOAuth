namespace Gatekeeper.Core.Models;

/// <summary>
/// Tracks historical password hashes to prevent password reuse.
/// </summary>
public sealed class PasswordHistory
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the user.</summary>
    public Guid UserId { get; set; }

    /// <summary>Hash of the historical password.</summary>
    public string PasswordHash { get; set; } = string.Empty;

    /// <summary>Timestamp when this password was set.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to user.</summary>
    public User User { get; set; } = null!;
}
