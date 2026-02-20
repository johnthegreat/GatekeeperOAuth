namespace Gatekeeper.Core.Models;

/// <summary>
/// A UMA 2.0 protected resource registered by a resource server.
/// </summary>
public sealed class UmaResource
{
    /// <summary>Unique resource identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant that owns this resource registration.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Client ID of the resource server that registered this resource.</summary>
    public Guid ResourceServerId { get; set; }

    /// <summary>Human-readable name of the resource.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Resource type URI (e.g., "http://www.example.com/rsrcs/photo").</summary>
    public string? Type { get; set; }

    /// <summary>URI for a resource icon.</summary>
    public string? IconUri { get; set; }

    /// <summary>Description of the resource.</summary>
    public string? Description { get; set; }

    /// <summary>User ID of the resource owner.</summary>
    public Guid OwnerId { get; set; }

    /// <summary>Comma-separated scopes that apply to this resource.</summary>
    public string Scopes { get; set; } = string.Empty;

    /// <summary>When the resource was registered.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>When the resource was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    // Navigation
    /// <summary>Policies attached to this resource.</summary>
    public List<UmaPolicy> Policies { get; set; } = [];
}
