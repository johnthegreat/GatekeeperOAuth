namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration for Kerberos/SPNEGO authentication.
/// </summary>
public sealed class KerberosOptions
{
    /// <summary>Config section name.</summary>
    public const string SectionName = "GATEKEEPER:Kerberos";

    /// <summary>Whether Kerberos/SPNEGO authentication is enabled.</summary>
    public bool Enabled { get; set; }

    /// <summary>The Kerberos realm (e.g., EXAMPLE.COM).</summary>
    public string Realm { get; set; } = string.Empty;

    /// <summary>KDC (Key Distribution Center) hostname or IP.</summary>
    public string KdcHost { get; set; } = string.Empty;

    /// <summary>Path to the keytab file for service principal authentication.</summary>
    public string KeytabPath { get; set; } = string.Empty;

    /// <summary>Service principal name (e.g., HTTP/server.example.com).</summary>
    public string ServicePrincipal { get; set; } = string.Empty;

    /// <summary>Whether to enable JIT (Just-In-Time) user provisioning from Kerberos principals.</summary>
    public bool JitProvisioningEnabled { get; set; }

    /// <summary>Paths that require Kerberos authentication.</summary>
    public List<string> ProtectedPaths { get; set; } = [];
}
