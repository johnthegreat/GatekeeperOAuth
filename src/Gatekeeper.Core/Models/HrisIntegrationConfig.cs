namespace Gatekeeper.Core.Models;

/// <summary>
/// Configuration for an HRIS provider integration, defining how employee data
/// maps to Gatekeeper users and groups.
/// </summary>
public sealed class HrisIntegrationConfig
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this configuration belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Human-readable name for this integration.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>The HRIS provider type.</summary>
    public HrisProviderType ProviderType { get; set; }

    /// <summary>Base URL or API endpoint for the HRIS provider.</summary>
    public string ApiBaseUrl { get; set; } = string.Empty;

    /// <summary>API key or OAuth token for authenticating with the provider.</summary>
    public string ApiKey { get; set; } = string.Empty;

    /// <summary>Optional subdomain (e.g., for BambooHR: companyname.bamboohr.com).</summary>
    public string? Subdomain { get; set; }

    /// <summary>Whether to sync users from this provider.</summary>
    public bool SyncUsers { get; set; } = true;

    /// <summary>Whether to sync groups/departments from this provider.</summary>
    public bool SyncGroups { get; set; } = true;

    /// <summary>Sync interval in minutes. 0 means manual sync only.</summary>
    public int SyncIntervalMinutes { get; set; } = 60;

    /// <summary>Whether this integration is enabled.</summary>
    public bool IsEnabled { get; set; } = true;

    /// <summary>JSON-serialized attribute mapping configuration.</summary>
    public string? AttributeMapping { get; set; }

    /// <summary>When the last sync completed successfully.</summary>
    public DateTimeOffset? LastSyncAt { get; set; }

    /// <summary>Status of the last sync (Success, Failed, InProgress).</summary>
    public string? LastSyncStatus { get; set; }

    /// <summary>When this config was created.</summary>
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>When this config was last modified.</summary>
    public DateTimeOffset? UpdatedAt { get; set; }
}
