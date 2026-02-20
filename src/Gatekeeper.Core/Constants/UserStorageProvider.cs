namespace Gatekeeper.Core.Constants;

/// <summary>
/// Identifies the user storage backend type used by <see cref="Interfaces.IUserStoreFactory"/>
/// to select the appropriate <see cref="Interfaces.IUserStore"/> implementation.
/// </summary>
public enum UserStorageProvider
{
    /// <summary>Default EF Core / PostgreSQL storage.</summary>
    Database,

    /// <summary>LDAP/Active Directory backend.</summary>
    Ldap,

    /// <summary>Custom external user store implementation.</summary>
    Custom
}
