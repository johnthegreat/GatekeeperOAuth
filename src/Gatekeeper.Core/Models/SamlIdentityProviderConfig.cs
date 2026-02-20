using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// SAML 2.0-specific configuration for an external Identity Provider.
/// Extends the generic <see cref="IdentityProvider"/> record with SAML-protocol details
/// including SSO endpoints, signing certificates, and attribute mappings.
/// </summary>
public sealed class SamlIdentityProviderConfig
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this SAML IdP configuration belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>Foreign key referencing the parent <see cref="IdentityProvider"/> record.</summary>
    public Guid IdentityProviderId { get; set; }

    /// <summary>The IdP's unique entity ID URI (matches the Issuer element in SAML responses).</summary>
    public string EntityId { get; set; } = string.Empty;

    /// <summary>URL of the IdP's Single Sign-On service endpoint where AuthnRequests are sent.</summary>
    public string SingleSignOnServiceUrl { get; set; } = string.Empty;

    /// <summary>URL of the IdP's Single Logout Service endpoint, if supported.</summary>
    public string? SingleLogoutServiceUrl { get; set; }

    /// <summary>PEM-encoded public X.509 certificate used to verify SAML response signatures.</summary>
    public string SigningCertificatePem { get; set; } = string.Empty;

    /// <summary>SAML binding type used to send AuthnRequests to this IdP (HTTP-POST or HTTP-Redirect).</summary>
    public SamlBinding SamlBinding { get; set; }

    /// <summary>Whether this IdP requires incoming AuthnRequests to be signed.</summary>
    public bool WantAuthnRequestsSigned { get; set; }

    /// <summary>
    /// JSON dictionary mapping SAML attribute names to Gatekeeper claim types.
    /// Example: <c>{"email": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"}</c>
    /// </summary>
    public string? AttributeMappingsJson { get; set; }

    /// <summary>Optional URL to retrieve the IdP's SAML metadata XML document for auto-configuration.</summary>
    public string? MetadataUrl { get; set; }

    /// <summary>Cached XML content of the IdP's SAML metadata document.</summary>
    public string? MetadataXml { get; set; }

    /// <summary>Whether this SAML IdP configuration is currently active.</summary>
    public bool IsActive { get; set; }

    /// <summary>Timestamp when this configuration was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when this configuration was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }

    /// <summary>Navigation property to the parent identity provider record.</summary>
    public IdentityProvider IdentityProvider { get; set; } = null!;
}
