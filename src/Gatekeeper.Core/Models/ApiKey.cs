namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents an API key for programmatic access.
/// </summary>
public sealed class ApiKey
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this API key belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Human-readable name for the API key.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>SHA-256 hash of the API key.</summary>
    public string KeyHash { get; set; } = string.Empty;

    /// <summary>First 8 characters of the key for identification purposes.</summary>
    public string KeyPrefix { get; set; } = string.Empty;

    /// <summary>Comma-separated list of scopes granted to this API key.</summary>
    public string Scopes { get; set; } = string.Empty;

    /// <summary>Whether this API key is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>Expiration timestamp for the API key.</summary>
    public DateTimeOffset? ExpiresAt { get; set; }

    /// <summary>Timestamp when the API key was last used.</summary>
    public DateTimeOffset? LastUsedAt { get; set; }

    /// <summary>Timestamp when the API key was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;
}
