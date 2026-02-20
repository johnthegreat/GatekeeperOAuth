namespace Gatekeeper.Core.Models;

/// <summary>
/// Configuration for an LDAP/Active Directory directory connection.
/// Bind credentials are encrypted at rest using AES-256-GCM.
/// </summary>
public sealed class LdapConnectionConfig
{
    /// <summary>Unique identifier for this LDAP connection configuration.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant that owns this LDAP connection.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Human-readable name for this connection (e.g. "Corporate AD").</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Hostname or IP address of the LDAP server.</summary>
    public string Host { get; set; } = string.Empty;

    /// <summary>TCP port for the LDAP connection. Defaults to 389 (636 for LDAPS).</summary>
    public int Port { get; set; } = 389;

    /// <summary>Base DN for directory searches (e.g. "dc=example,dc=com").</summary>
    public string BaseDn { get; set; } = string.Empty;

    /// <summary>Distinguished name used for the bind account (service account DN), or null for anonymous bind.</summary>
    public string? BindDn { get; set; }

    /// <summary>AES-256-GCM encrypted bind account password. Null for anonymous bind.</summary>
    public string? BindCredentialEncrypted { get; set; }

    /// <summary>Whether to use LDAPS (TLS from the start on a dedicated port).</summary>
    public bool UseTls { get; set; }

    /// <summary>Whether to upgrade a plain LDAP connection to TLS via the StartTLS extended operation.</summary>
    public bool UseStartTls { get; set; }

    /// <summary>
    /// LDAP search filter template for locating a user by username.
    /// Use <c>{0}</c> as the placeholder for the supplied username.
    /// Defaults to "(uid={0})". For Active Directory use "(sAMAccountName={0})".
    /// </summary>
    public string SearchFilter { get; set; } = "(uid={0})";

    /// <summary>
    /// Optional override for the user search base DN. When null the top-level
    /// <see cref="BaseDn"/> is used.
    /// </summary>
    public string? UserSearchBase { get; set; }

    /// <summary>
    /// Optional override for the group search base DN. When null the top-level
    /// <see cref="BaseDn"/> is used.
    /// </summary>
    public string? GroupSearchBase { get; set; }

    /// <summary>
    /// JSON dictionary mapping LDAP attribute names to Gatekeeper claim types
    /// (e.g. <c>{"mail":"email","cn":"name"}</c>).
    /// </summary>
    public string? AttributeMappingsJson { get; set; }

    /// <summary>How frequently the directory sync job should run, in minutes. Defaults to 60.</summary>
    public int SyncIntervalMinutes { get; set; } = 60;

    /// <summary>Whether this LDAP connection is enabled for authentication and sync.</summary>
    public bool IsActive { get; set; }

    /// <summary>When this configuration was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>When this configuration was last modified.</summary>
    public DateTimeOffset UpdatedAt { get; set; }
}
