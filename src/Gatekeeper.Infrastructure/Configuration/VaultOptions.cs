namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration options for HashiCorp Vault integration.
/// Bound from the <c>GATEKEEPER:Vault</c> configuration section.
/// </summary>
public sealed class VaultOptions
{
    /// <summary>Configuration section name for binding.</summary>
    public const string SectionName = "GATEKEEPER:Vault";

    /// <summary>
    /// The Vault server address (e.g., "https://vault.example.com:8200").
    /// </summary>
    public string VaultAddress { get; set; } = string.Empty;

    /// <summary>
    /// The Vault authentication token.
    /// In production, prefer AppRole or Kubernetes auth instead of a static token.
    /// </summary>
    public string VaultToken { get; set; } = string.Empty;

    /// <summary>
    /// The KV secrets engine mount path. Default: "secret".
    /// </summary>
    public string MountPath { get; set; } = "secret";
}
