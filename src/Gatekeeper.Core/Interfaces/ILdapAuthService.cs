using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Authenticates a user against a configured LDAP/Active Directory connection.
/// Orchestrates user lookup, bind verification, and attribute mapping.
/// </summary>
public interface ILdapAuthService
{
    /// <summary>
    /// Attempts to authenticate the supplied credentials against the LDAP
    /// connection identified by <paramref name="connectionId"/>.
    /// </summary>
    /// <remarks>
    /// The implementation must:
    /// <list type="number">
    ///   <item>Resolve and decrypt the bind credential for the service account.</item>
    ///   <item>Search for the user DN using the configured search filter.</item>
    ///   <item>Re-bind using the found user DN and the supplied password.</item>
    ///   <item>Map LDAP attributes to a <see cref="LdapUserDto"/> on success.</item>
    /// </list>
    /// Returns <c>null</c> on any authentication failure (user not found, wrong password, etc.).
    /// Never throws on credential failure — only on infrastructure errors.
    /// </remarks>
    /// <param name="connectionId">Identifier of the <c>LdapConnectionConfig</c> to authenticate against.</param>
    /// <param name="username">Username supplied by the user (substituted into the LDAP search filter).</param>
    /// <param name="password">Plaintext password supplied by the user.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// A <see cref="LdapUserDto"/> when authentication succeeds; <c>null</c> when it fails.
    /// </returns>
    Task<LdapUserDto?> AuthenticateAsync(Guid connectionId, string username, string password, CancellationToken ct);
}
