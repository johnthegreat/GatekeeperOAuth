using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models;

/// <summary>
/// Configuration for a SAML 2.0 Service Provider (SP) that this Gatekeeper instance acts as IdP for.
/// Stores the SP metadata required to generate signed assertions and validate SP requests.
/// </summary>
public sealed class SamlServiceProviderConfig
{
    /// <summary>Unique identifier.</summary>
    public Guid Id { get; set; }

    /// <summary>Tenant this SP configuration belongs to.</summary>
    public Guid TenantId { get; set; }

    /// <summary>The SP's unique entity ID URI (matches the Issuer element in SAML requests).</summary>
    public string EntityId { get; set; } = string.Empty;

    /// <summary>URL of the SP's Assertion Consumer Service endpoint where Gatekeeper sends SAML responses.</summary>
    public string AssertionConsumerServiceUrl { get; set; } = string.Empty;

    /// <summary>URL of the SP's Single Logout Service endpoint, if single logout is supported.</summary>
    public string? SingleLogoutServiceUrl { get; set; }

    /// <summary>Thumbprint of the SP's signing certificate used to verify signed AuthnRequests.</summary>
    public string? SigningCertificateThumbprint { get; set; }

    /// <summary>Whether Gatekeeper must sign assertions issued to this SP.</summary>
    public bool WantAssertionsSigned { get; set; }

    /// <summary>Whether Gatekeeper must sign the SAML response envelope issued to this SP.</summary>
    public bool WantResponseSigned { get; set; }

    /// <summary>The NameID format this SP expects in assertions.</summary>
    public SamlNameIdFormat NameIdFormat { get; set; }

    /// <summary>Whether this SP configuration is currently active and can receive assertions.</summary>
    public bool IsActive { get; set; }

    /// <summary>Timestamp when this configuration was created.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Timestamp when this configuration was last updated.</summary>
    public DateTimeOffset UpdatedAt { get; set; }
}
