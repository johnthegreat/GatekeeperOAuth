namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration for Cloud IAM token exchange integrations.
/// Bound from GATEKEEPER:CloudIam configuration section.
/// </summary>
public sealed class CloudIamOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "GATEKEEPER:CloudIam";

    /// <summary>Whether Cloud IAM token exchange is enabled.</summary>
    public bool Enabled { get; set; }

    /// <summary>Default credential duration in seconds for AWS STS (default 3600).</summary>
    public int AwsDefaultDurationSeconds { get; set; } = 3600;

    /// <summary>AWS STS endpoint override (for testing or GovCloud).</summary>
    public string? AwsStsEndpoint { get; set; }

    /// <summary>Azure AD authority URL override (default: https://login.microsoftonline.com).</summary>
    public string AzureAuthority { get; set; } = "https://login.microsoftonline.com";

    /// <summary>GCP token endpoint override.</summary>
    public string GcpTokenEndpoint { get; set; } = "https://sts.googleapis.com/v1/token";
}
