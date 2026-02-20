using Gatekeeper.Core.Constants;

namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration options for Hardware Security Module integration.
/// </summary>
public sealed class HsmOptions
{
    /// <summary>Whether HSM integration is enabled.</summary>
    public bool Enabled { get; set; }

    /// <summary>The HSM provider type to use.</summary>
    public HsmProviderType ProviderType { get; set; } = HsmProviderType.Software;

    /// <summary>Connection timeout in seconds.</summary>
    public int ConnectionTimeoutSeconds { get; set; } = 30;

    /// <summary>Maximum connection pool size.</summary>
    public int MaxPoolSize { get; set; } = 10;
}

/// <summary>
/// Configuration options for AWS CloudHSM.
/// </summary>
public sealed class AwsCloudHsmOptions
{
    /// <summary>Cluster ID for the AWS CloudHSM cluster.</summary>
    public string ClusterId { get; set; } = string.Empty;

    /// <summary>HSM IP address for PKCS#11 connections.</summary>
    public string HsmIpAddress { get; set; } = string.Empty;

    /// <summary>Crypto user name for HSM operations.</summary>
    public string CryptoUser { get; set; } = string.Empty;

    /// <summary>Crypto user password for HSM authentication.</summary>
    public string CryptoPassword { get; set; } = string.Empty;

    /// <summary>Path to the PKCS#11 library (libcloudhsm_pkcs11.so).</summary>
    public string Pkcs11LibraryPath { get; set; } = "/opt/cloudhsm/lib/libcloudhsm_pkcs11.so";

    /// <summary>AWS region for the CloudHSM cluster.</summary>
    public string Region { get; set; } = "us-east-1";
}

/// <summary>
/// Configuration options for Azure Key Vault HSM integration.
/// </summary>
public sealed class AzureKeyVaultOptions
{
    /// <summary>The URI of the Azure Key Vault (e.g., https://myvault.vault.azure.net/).</summary>
    public string VaultUri { get; set; } = string.Empty;

    /// <summary>Azure AD tenant ID for authentication.</summary>
    public string TenantId { get; set; } = string.Empty;

    /// <summary>Client ID for service principal authentication. If empty, uses managed identity.</summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>Client secret for service principal authentication.</summary>
    public string ClientSecret { get; set; } = string.Empty;

    /// <summary>Whether to use Azure Managed Identity for authentication.</summary>
    public bool UseManagedIdentity { get; set; } = true;

    /// <summary>Whether to use HSM-backed keys (Key Vault Managed HSM).</summary>
    public bool UseHsmBackedKeys { get; set; } = true;
}
