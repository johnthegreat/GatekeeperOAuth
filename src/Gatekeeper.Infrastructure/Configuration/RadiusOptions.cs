namespace Gatekeeper.Infrastructure.Configuration;

/// <summary>
/// Configuration options for RADIUS server integration (RFC 2865).
/// </summary>
public sealed class RadiusOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "GATEKEEPER:Radius";

    /// <summary>Whether RADIUS authentication is enabled.</summary>
    public bool Enabled { get; set; }

    /// <summary>UDP port to listen on (default 1812).</summary>
    public int Port { get; set; } = 1812;

    /// <summary>Shared secret for RADIUS client/server authentication.</summary>
    public string SharedSecret { get; set; } = string.Empty;

    /// <summary>Allowed NAS IP addresses. Empty list allows all.</summary>
    public List<string> AllowedNasAddresses { get; set; } = [];

    /// <summary>Authentication timeout in seconds.</summary>
    public int AuthTimeoutSeconds { get; set; } = 30;

    /// <summary>Whether PAP authentication is enabled.</summary>
    public bool PapEnabled { get; set; } = true;

    /// <summary>Whether CHAP authentication is enabled.</summary>
    public bool ChapEnabled { get; set; } = true;

    /// <summary>Whether MS-CHAPv2 authentication is enabled.</summary>
    public bool MsChapV2Enabled { get; set; } = true;
}
