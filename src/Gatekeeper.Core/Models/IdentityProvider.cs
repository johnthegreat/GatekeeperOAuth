using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Configuration for an external identity provider (OIDC, SAML, LDAP, etc.).
/// </summary>
public sealed class IdentityProvider
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this IdP belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Internal name (e.g. "planning_center").</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Human-readable display name.</summary>
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>Protocol type (OIDC, SAML, LDAP, Custom).</summary>
    public IdentityProviderType ProviderType { get; set; }

    /// <summary>Whether this IdP is currently enabled.</summary>
    public bool IsActive { get; set; }

    /// <summary>Whether to auto-link external accounts to existing users by email.</summary>
    public bool IsAutoLinkEnabled { get; set; }

    /// <summary>JSON blob with provider-specific settings (authority, client_id, etc.).</summary>
    public string Configuration { get; set; } = string.Empty;

    /// <summary>JSON blob with claim mapping rules.</summary>
    public string? ClaimMappings { get; set; }

    /// <summary>Timestamp when the IdP was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when the IdP was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>Navigation to tenant.</summary>
    public Tenant Tenant { get; set; } = null!;
}
