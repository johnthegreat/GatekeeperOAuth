namespace Gatekeeper.Core.Models;

/// <summary>
/// An allowed redirect URI for an OAuth client.
/// </summary>
public sealed class ClientRedirectUri
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>FK to the owning client.</summary>
    public Guid ClientId { get; set; }

    /// <summary>The redirect URI (exact match validation).</summary>
    public string Uri { get; set; } = string.Empty;

    /// <summary>Timestamp when this URI was registered.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to owning client.</summary>
    public Client Client { get; set; } = null!;
}
