using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// <see cref="IUserStoreFactory"/> implementation that selects the appropriate
/// <see cref="IUserStore"/> based on the current tenant's configured storage provider.
/// Supports <see cref="UserStorageProvider.Database"/> and <see cref="UserStorageProvider.Ldap"/>.
/// </summary>
public sealed class UserStoreFactory : IUserStoreFactory
{
    private readonly DatabaseUserStore _databaseUserStore;
    private readonly GatekeeperDbContext _db;
    private readonly ILdapConnectionManager _ldapConnectionManager;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<LdapUserStore> _ldapLogger;

    /// <summary>
    /// Initializes a new instance of <see cref="UserStoreFactory"/>.
    /// </summary>
    public UserStoreFactory(
        DatabaseUserStore databaseUserStore,
        GatekeeperDbContext db,
        ILdapConnectionManager ldapConnectionManager,
        ITenantProvider tenantProvider,
        ILogger<LdapUserStore> ldapLogger)
    {
        _databaseUserStore = databaseUserStore;
        _db = db;
        _ldapConnectionManager = ldapConnectionManager;
        _tenantProvider = tenantProvider;
        _ldapLogger = ldapLogger;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Checks for an active LDAP connection configured for the current tenant.
    /// If found, returns a <see cref="LdapUserStore"/> backed by that connection.
    /// Otherwise falls back to the <see cref="DatabaseUserStore"/>.
    /// </remarks>
    public IUserStore GetUserStore()
    {
        // Check if tenant has an active LDAP connection
        Guid? tenantId = _tenantProvider.GetCurrentTenantId();
        if (tenantId is null)
            return _databaseUserStore;

        LdapConnectionConfig? ldapConfig = _db.Set<LdapConnectionConfig>()
            .AsNoTracking()
            .FirstOrDefault(c => c.TenantId == tenantId.Value && c.IsActive);

        if (ldapConfig is not null)
        {
            return new LdapUserStore(_db, _ldapConnectionManager, ldapConfig, _ldapLogger);
        }

        return _databaseUserStore;
    }
}
