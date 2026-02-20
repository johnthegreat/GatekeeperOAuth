using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Low-level abstraction for LDAP network operations: connecting, binding,
/// and searching a directory server. Implementations handle protocol details
/// (LDAP, LDAPS, StartTLS) and are responsible for connection pooling.
/// </summary>
public interface ILdapConnectionManager
{
    /// <summary>
    /// Tests the connectivity and bind credentials for the supplied configuration.
    /// Does not modify any directory data.
    /// </summary>
    /// <param name="config">The LDAP connection parameters to test.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="LdapConnectionTestResult"/> describing the outcome.</returns>
    Task<LdapConnectionTestResult> TestConnectionAsync(LdapConnectionConfig config, CancellationToken ct);

    /// <summary>
    /// Attempts to authenticate a user by binding to the directory with the
    /// supplied user DN and plaintext password. Returns <c>true</c> when the
    /// bind succeeds (password correct); <c>false</c> otherwise.
    /// </summary>
    /// <param name="config">The LDAP connection parameters.</param>
    /// <param name="userDn">Full distinguished name of the user to bind as.</param>
    /// <param name="password">Plaintext password for the bind operation.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns><c>true</c> if the user bind succeeded; otherwise <c>false</c>.</returns>
    Task<bool> BindAsync(LdapConnectionConfig config, string userDn, string password, CancellationToken ct);

    /// <summary>
    /// Searches for a single user entry matching the given username using the
    /// search filter defined in <paramref name="config"/>.
    /// </summary>
    /// <param name="config">The LDAP connection parameters.</param>
    /// <param name="username">The username to search for (substituted into the search filter).</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="LdapUserDto"/> when the user is found; otherwise <c>null</c>.</returns>
    Task<LdapUserDto?> SearchUserAsync(LdapConnectionConfig config, string username, CancellationToken ct);

    /// <summary>
    /// Searches for all user entries matching the supplied LDAP filter expression.
    /// Used during directory sync to enumerate users for provisioning.
    /// </summary>
    /// <param name="config">The LDAP connection parameters.</param>
    /// <param name="filter">A valid LDAP search filter string (e.g. "(objectClass=person)").</param>
    /// <param name="maxResults">Maximum number of entries to return.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A read-only list of matching <see cref="LdapUserDto"/> entries.</returns>
    Task<IReadOnlyList<LdapUserDto>> SearchUsersAsync(LdapConnectionConfig config, string filter, int maxResults, CancellationToken ct);

    /// <summary>
    /// Returns the distinguished names of all groups that the specified user belongs to.
    /// </summary>
    /// <param name="config">The LDAP connection parameters.</param>
    /// <param name="userDn">Full distinguished name of the user whose group memberships to resolve.</param>
    /// <param name="resolveNested">
    /// When <c>true</c>, recursively resolves nested group memberships
    /// (e.g. via "memberOf:1.2.840.113556.1.4.1941:" on Active Directory).
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A read-only list of group distinguished name strings.</returns>
    Task<IReadOnlyList<string>> GetGroupMembershipsAsync(LdapConnectionConfig config, string userDn, bool resolveNested, CancellationToken ct);
}
