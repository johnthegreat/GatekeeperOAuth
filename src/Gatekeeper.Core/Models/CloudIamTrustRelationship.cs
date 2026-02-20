namespace Gatekeeper.Core.Models;

/// <summary>
/// Defines a trust relationship between a Gatekeeper client and a cloud IAM provider,
/// allowing token exchange from Gatekeeper tokens to cloud-native credentials.
/// </summary>
public sealed class CloudIamTrustRelationship
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this trust belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>The Gatekeeper client authorized for this exchange.</summary>
    public Guid ClientId { get; set; }

    /// <summary>Target cloud provider.</summary>
    public CloudProvider Provider { get; set; }

    /// <summary>AWS: IAM Role ARN. Azure: Application (client) ID. GCP: Service account email.</summary>
    public string TargetIdentifier { get; set; } = string.Empty;

    /// <summary>AWS: External ID for AssumeRole. Azure: Tenant ID. GCP: Workload identity pool provider.</summary>
    public string? ProviderConfig { get; set; }

    /// <summary>AWS: Region. Azure: Authority URL. GCP: Project ID.</summary>
    public string? Region { get; set; }

    /// <summary>Space-delimited scopes/permissions to request from the cloud provider.</summary>
    public string? RequestedScopes { get; set; }

    /// <summary>Whether this trust relationship is active.</summary>
    public bool IsActive { get; set; } = true;

    /// <summary>When this trust relationship was created.</summary>
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>When this trust relationship was last modified.</summary>
    public DateTimeOffset? UpdatedAt { get; set; }

    /// <summary>Navigation property to the owning client.</summary>
    public Client? Client { get; set; }
}
