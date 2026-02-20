using System.Text.Json.Serialization;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of an LDAP server connectivity and bind test.
/// </summary>
public sealed record LdapConnectionTestResult
{
    /// <summary>Whether the connection and bind succeeded.</summary>
    public required bool Success { get; init; }

    /// <summary>Human-readable message describing the outcome or error.</summary>
    public required string Message { get; init; }

    /// <summary>
    /// Detected directory server type, e.g. "ActiveDirectory" or "OpenLDAP".
    /// Null when the test failed before type detection was possible.
    /// </summary>
    public string? ServerType { get; init; }

    /// <summary>Whether the configured base DN was found and is reachable.</summary>
    public required bool BaseDnValid { get; init; }
}

/// <summary>
/// Representation of a user entry returned from an LDAP search operation.
/// </summary>
public sealed record LdapUserDto
{
    /// <summary>Full distinguished name of the user entry.</summary>
    public required string Dn { get; init; }

    /// <summary>Username attribute value (e.g. uid or sAMAccountName).</summary>
    public string? Username { get; init; }

    /// <summary>Email address from the LDAP entry (e.g. mail attribute).</summary>
    public string? Email { get; init; }

    /// <summary>Display name from the LDAP entry (e.g. cn or displayName attribute).</summary>
    public string? DisplayName { get; init; }

    /// <summary>List of group distinguished names the user belongs to.</summary>
    public List<string> Groups { get; init; } = [];

    /// <summary>
    /// All raw LDAP attributes returned for this entry, keyed by attribute name.
    /// Each attribute may have multiple values.
    /// </summary>
    public Dictionary<string, List<string>> Attributes { get; init; } = [];
}

/// <summary>
/// Summary of directory synchronization status for a given LDAP connection.
/// </summary>
public sealed record DirectorySyncStatusDto
{
    /// <summary>The LDAP connection configuration identifier.</summary>
    public required Guid ConnectionId { get; init; }

    /// <summary>Current status string (e.g. "Completed", "InProgress", "Failed").</summary>
    public required string Status { get; init; }

    /// <summary>When the last successful or attempted sync completed. Null if never synced.</summary>
    public DateTimeOffset? LastSyncAt { get; init; }

    /// <summary>Number of users created in the most recent sync.</summary>
    public required int UsersCreated { get; init; }

    /// <summary>Number of users updated in the most recent sync.</summary>
    public required int UsersUpdated { get; init; }

    /// <summary>Error message from the most recent sync, if it failed.</summary>
    public string? ErrorMessage { get; init; }
}
