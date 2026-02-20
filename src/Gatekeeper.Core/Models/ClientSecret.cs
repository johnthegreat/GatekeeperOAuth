namespace Gatekeeper.Core.Models;

/// <summary>
/// Hashed client secret for confidential clients.
/// </summary>
public sealed class ClientSecret
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the owning client.</summary>
    public Guid ClientId { get; set; }

    /// <summary>Argon2id hash of the client secret.</summary>
    public string HashedValue { get; set; } = string.Empty;

    /// <summary>Optional description (e.g. "Production key").</summary>
    public string? Description { get; set; }

    /// <summary>When this secret expires (null = never).</summary>
    public DateTimeOffset? ExpiresAt { get; set; }

    /// <summary>Whether this secret is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>Timestamp when the secret was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to owning client.</summary>
    public Client Client { get; set; } = null!;
}
