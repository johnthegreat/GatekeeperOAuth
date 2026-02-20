using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Persisted result record for a single directory synchronization run.
/// One record is written per sync invocation regardless of outcome.
/// </summary>
public sealed class DirectorySyncResult
{
    /// <summary>Unique identifier for this sync result record.</summary>
    public Guid Id { get; set; }

    /// <summary>The LDAP connection configuration that was synced.</summary>
    public Guid LdapConnectionConfigId { get; set; }

    /// <summary>Tenant context for this sync result.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Terminal or current status of the sync run.</summary>
    public DirectorySyncStatus Status { get; set; }

    /// <summary>Number of new user accounts created during the sync.</summary>
    public int UsersCreated { get; set; }

    /// <summary>Number of existing user accounts updated during the sync.</summary>
    public int UsersUpdated { get; set; }

    /// <summary>Number of user accounts disabled (deprovisioned) during the sync.</summary>
    public int UsersDisabled { get; set; }

    /// <summary>Number of new groups created during the sync.</summary>
    public int GroupsCreated { get; set; }

    /// <summary>Number of existing groups updated during the sync.</summary>
    public int GroupsUpdated { get; set; }

    /// <summary>Human-readable error description when <see cref="Status"/> is <see cref="DirectorySyncStatus.Failed"/>.</summary>
    public string? ErrorMessage { get; set; }

    /// <summary>When the sync run began.</summary>
    public DateTimeOffset StartedAt { get; set; }

    /// <summary>When the sync run finished. Null if the sync is still in progress.</summary>
    public DateTimeOffset? CompletedAt { get; set; }

    /// <summary>When this record was persisted to the database.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    // ── Navigation properties ────────────────────────────────
    /// <summary>The LDAP connection configuration that produced this result.</summary>
    public LdapConnectionConfig? LdapConnectionConfig { get; set; }
}
