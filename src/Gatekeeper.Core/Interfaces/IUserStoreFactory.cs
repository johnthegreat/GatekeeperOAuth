namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Factory for selecting the appropriate user store based on tenant configuration.
/// In Phase 6 the default implementation always returns the database-backed store.
/// Future phases will inspect tenant configuration to select LDAP or custom stores.
/// </summary>
public interface IUserStoreFactory
{
    /// <summary>
    /// Gets the <see cref="IUserStore"/> for the current tenant/configuration.
    /// </summary>
    IUserStore GetUserStore();
}
