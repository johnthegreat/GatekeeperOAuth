namespace Gatekeeper.Core.Constants;

/// <summary>
/// Type of external identity provider.
/// </summary>
public enum IdentityProviderType
{
    /// <summary>OpenID Connect provider.</summary>
    Oidc,

    /// <summary>SAML 2.0 provider.</summary>
    Saml,

    /// <summary>LDAP/Active Directory provider.</summary>
    Ldap,

    /// <summary>Custom provider implementation.</summary>
    Custom
}
