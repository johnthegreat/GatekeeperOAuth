namespace Gatekeeper.Core.Models;

/// <summary>
/// Supported cloud IAM providers for token exchange.
/// </summary>
public enum CloudProvider
{
    /// <summary>Amazon Web Services (STS AssumeRoleWithWebIdentity).</summary>
    Aws,
    /// <summary>Microsoft Azure (Azure AD on-behalf-of flow).</summary>
    Azure,
    /// <summary>Google Cloud Platform (workload identity federation).</summary>
    Gcp
}
