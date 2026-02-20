namespace Gatekeeper.Core.Models;

/// <summary>
/// Represents a tenant in the multi-tenant system.
/// Each tenant has isolated data via PostgreSQL schema.
/// </summary>
public sealed class Tenant
{
    /// <summary>
    /// Unique identifier for the tenant.
    /// </summary>
    public Guid Id { get; set; }

    /// <summary>
    /// Display name of the tenant.
    /// </summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// URL-friendly slug for the tenant.
    /// </summary>
    public string Slug { get; set; } = string.Empty;

    /// <summary>
    /// PostgreSQL schema name for this tenant.
    /// </summary>
    public string SchemaName { get; set; } = string.Empty;

    /// <summary>
    /// Whether the tenant is active.
    /// </summary>
    public bool IsActive { get; set; }

    /// <summary>
    /// JSON blob containing tenant-specific settings.
    /// </summary>
    public string? Settings { get; set; }

    /// <summary>
    /// Timestamp when the tenant was created.
    /// </summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>
    /// Timestamp when the tenant was last updated.
    /// </summary>
    public DateTimeOffset UpdatedAt { get; set; }
}
