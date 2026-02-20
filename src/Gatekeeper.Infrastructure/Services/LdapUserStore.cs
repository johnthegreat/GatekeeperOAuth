using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// LDAP-backed implementation of <see cref="IUserStore"/>.
/// Authentication is delegated to the LDAP directory via <see cref="ILdapConnectionManager"/>.
/// Profile data (creation, update, delete) falls through to the database — LDAP is
/// treated as the authentication authority while EF Core provides the local profile store.
/// </summary>
public sealed class LdapUserStore : IUserStore
{
    private readonly GatekeeperDbContext _db;
    private readonly ILdapConnectionManager _ldapConnectionManager;
    private readonly LdapConnectionConfig _connectionConfig;
    private readonly ILogger<LdapUserStore> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="LdapUserStore"/>.
    /// </summary>
    /// <param name="db">Database context for local profile storage.</param>
    /// <param name="ldapConnectionManager">LDAP connection manager for authentication operations.</param>
    /// <param name="connectionConfig">The LDAP connection configuration to use.</param>
    /// <param name="logger">Structured logger.</param>
    public LdapUserStore(
        GatekeeperDbContext db,
        ILdapConnectionManager ldapConnectionManager,
        LdapConnectionConfig connectionConfig,
        ILogger<LdapUserStore> logger)
    {
        _db = db;
        _ldapConnectionManager = ldapConnectionManager;
        _connectionConfig = connectionConfig;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<User?> FindByIdAsync(Guid userId, CancellationToken ct)
    {
        return await _db.Users
            .Include(u => u.Credentials)
            .FirstOrDefaultAsync(u => u.Id == userId, ct);
    }

    /// <inheritdoc />
    public async Task<User?> FindByUsernameAsync(string username, CancellationToken ct)
    {
        return await _db.Users
            .Include(u => u.Credentials)
            .FirstOrDefaultAsync(u => u.Username == username, ct);
    }

    /// <inheritdoc />
    public async Task<User?> FindByEmailAsync(string email, CancellationToken ct)
    {
        return await _db.Users
            .Include(u => u.Credentials)
            .FirstOrDefaultAsync(u => u.Email == email, ct);
    }

    /// <inheritdoc />
    public async Task<User> CreateAsync(User user, CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        user.CreatedAt = now;
        user.UpdatedAt = now;

        _db.Users.Add(user);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created LDAP-backed user {Username} ({UserId})", user.Username, user.Id);
        return user;
    }

    /// <inheritdoc />
    public async Task<User> UpdateAsync(User user, CancellationToken ct)
    {
        user.UpdatedAt = DateTimeOffset.UtcNow;
        _db.Users.Update(user);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Updated LDAP-backed user {Username} ({UserId})", user.Username, user.Id);
        return user;
    }

    /// <inheritdoc />
    public async Task DeleteAsync(Guid userId, CancellationToken ct)
    {
        User? user = await _db.Users.FindAsync([userId], ct);
        if (user is null)
            return;

        _db.Users.Remove(user);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Deleted LDAP-backed user {Username} ({UserId})", user.Username, userId);
    }

    /// <inheritdoc />
    /// <remarks>
    /// Authentication is performed against the LDAP directory. The method:
    /// 1. Searches for the user DN via the configured search filter.
    /// 2. Attempts a bind with the found DN and the supplied password.
    /// 3. On success, returns the local user profile (creating one via JIT if needed).
    /// The <paramref name="passwordHash"/> parameter is accepted for interface compatibility
    /// but is NOT used — LDAP bind validates the plaintext password.
    /// </remarks>
    public async Task<User?> AuthenticateAsync(string username, string passwordHash, CancellationToken ct)
    {
        // Step 1: Search for the user in LDAP
        LdapUserDto? ldapUser = await _ldapConnectionManager.SearchUserAsync(
            _connectionConfig, username, ct);

        if (ldapUser is null)
        {
            _logger.LogDebug("LDAP user not found for username {Username}", username);
            return null;
        }

        // Step 2: Attempt LDAP bind with user DN and password
        // Note: passwordHash is actually the plaintext password passed through the interface
        bool bindSuccess = await _ldapConnectionManager.BindAsync(
            _connectionConfig, ldapUser.Dn, passwordHash, ct);

        if (!bindSuccess)
        {
            _logger.LogDebug("LDAP bind failed for user {Username}", username);
            return null;
        }

        _logger.LogInformation("LDAP bind succeeded for user {Username}", username);

        // Step 3: Return the local profile (JIT provisioning is handled by the caller)
        return await _db.Users
            .Include(u => u.Credentials)
            .FirstOrDefaultAsync(u => u.Username == username, ct);
    }

    /// <inheritdoc />
    public async Task<User?> FindByExternalIdAsync(string provider, string externalId, CancellationToken ct)
    {
        Guid? identityProviderId = await _db.IdentityProviders
            .Where(idp => idp.Name == provider)
            .Select(idp => (Guid?)idp.Id)
            .FirstOrDefaultAsync(ct);

        if (identityProviderId is null)
            return null;

        UserExternalId? externalLink = await _db.UserExternalIds
            .Include(e => e.User)
                .ThenInclude(u => u.Credentials)
            .FirstOrDefaultAsync(
                e => e.IdentityProviderId == identityProviderId.Value
                  && e.ExternalSubject == externalId,
                ct);

        return externalLink?.User;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<User>> SearchAsync(
        Guid tenantId, string query, int page, int pageSize, CancellationToken ct)
    {
        string lowerQuery = query.ToLowerInvariant();

        return await _db.Users
            .Where(u => u.TenantId == tenantId
                && (u.Username.ToLower().Contains(lowerQuery)
                    || u.Email.ToLower().Contains(lowerQuery)
                    || (u.DisplayName != null && u.DisplayName.ToLower().Contains(lowerQuery))))
            .OrderBy(u => u.Username)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<bool> ExistsByEmailAsync(string email, CancellationToken ct)
    {
        return await _db.Users.AnyAsync(u => u.Email == email, ct);
    }
}
