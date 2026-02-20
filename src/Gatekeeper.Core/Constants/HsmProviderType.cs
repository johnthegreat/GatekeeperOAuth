namespace Gatekeeper.Core.Constants;

/// <summary>
/// Types of Hardware Security Module providers supported.
/// </summary>
public enum HsmProviderType
{
    /// <summary>Software-only key storage (no HSM). Default fallback.</summary>
    Software,

    /// <summary>AWS CloudHSM via PKCS#11.</summary>
    AwsCloudHsm,

    /// <summary>Azure Key Vault (keys stored in Azure-managed HSM).</summary>
    AzureKeyVault,

    /// <summary>Generic PKCS#11 HSM device.</summary>
    Pkcs11
}
