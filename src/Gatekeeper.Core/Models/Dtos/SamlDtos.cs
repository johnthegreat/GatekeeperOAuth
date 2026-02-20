using System.Text.Json.Serialization;
using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Represents a deserialized SAML 2.0 AuthnRequest sent by a Service Provider.
/// </summary>
public sealed record SamlAuthnRequestDto
{
    /// <summary>Unique identifier (_ID attribute) of the AuthnRequest XML element.</summary>
    public string Id { get; init; } = string.Empty;

    /// <summary>Entity ID of the SP that issued the AuthnRequest.</summary>
    public string Issuer { get; init; } = string.Empty;

    /// <summary>URL of the IdP's SSO service endpoint the request is addressed to.</summary>
    public string Destination { get; init; } = string.Empty;

    /// <summary>SP endpoint URL where the IdP should send the SAML response.</summary>
    public string AssertionConsumerServiceUrl { get; init; } = string.Empty;

    /// <summary>Requested NameID policy format (SAML URN string), if specified.</summary>
    public string? NameIdPolicy { get; init; }

    /// <summary>Whether the IdP must re-authenticate the user even if a session exists.</summary>
    public bool ForceAuthn { get; init; }

    /// <summary>Whether the IdP must not visibly interact with the user during authentication.</summary>
    public bool IsPassive { get; init; }

    /// <summary>Requested authentication context class reference, if specified.</summary>
    public string? RequestedAuthnContext { get; init; }

    /// <summary>Timestamp when the AuthnRequest was created (IssueInstant attribute).</summary>
    public DateTimeOffset CreatedAt { get; init; }
}

/// <summary>
/// Represents a validated SAML 2.0 assertion extracted from a SAML response.
/// </summary>
public sealed record SamlAssertionDto
{
    /// <summary>Unique identifier of the assertion XML element.</summary>
    public string Id { get; init; } = string.Empty;

    /// <summary>Entity ID of the IdP that issued the assertion.</summary>
    public string Issuer { get; init; } = string.Empty;

    /// <summary>Subject NameID value identifying the authenticated user.</summary>
    public string Subject { get; init; } = string.Empty;

    /// <summary>The raw NameID value.</summary>
    public string NameId { get; init; } = string.Empty;

    /// <summary>The NameID format URN string (e.g., urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress).</summary>
    public string NameIdFormat { get; init; } = string.Empty;

    /// <summary>The audience restriction URI that this assertion is intended for.</summary>
    public string Audience { get; init; } = string.Empty;

    /// <summary>Timestamp when the authentication act took place.</summary>
    public DateTimeOffset AuthnInstant { get; init; }

    /// <summary>Session index value from the AuthnStatement, used for SLO correlation.</summary>
    public string? SessionIndex { get; init; }

    /// <summary>The assertion's NotBefore validity condition.</summary>
    public DateTimeOffset NotBefore { get; init; }

    /// <summary>The assertion's NotOnOrAfter validity condition.</summary>
    public DateTimeOffset NotOnOrAfter { get; init; }

    /// <summary>
    /// Attribute statements from the assertion, keyed by attribute name.
    /// Values are lists because SAML attributes may have multiple values.
    /// </summary>
    public Dictionary<string, List<string>> Attributes { get; init; } = [];
}

/// <summary>
/// Represents a parsed SAML 2.0 response message received from an Identity Provider.
/// </summary>
public sealed record SamlResponseDto
{
    /// <summary>Unique identifier of the SAML response XML element.</summary>
    public string Id { get; init; } = string.Empty;

    /// <summary>The ID of the AuthnRequest this response is replying to, if any (InResponseTo attribute).</summary>
    public string? InResponseTo { get; init; }

    /// <summary>Entity ID of the IdP that issued this response.</summary>
    public string Issuer { get; init; } = string.Empty;

    /// <summary>URL of the SP's ACS endpoint this response is addressed to.</summary>
    public string? Destination { get; init; }

    /// <summary>Status code string (e.g., urn:oasis:names:tc:SAML:2.0:status:Success).</summary>
    public string Status { get; init; } = string.Empty;

    /// <summary>The validated assertion contained in this response, or null if authentication failed.</summary>
    public SamlAssertionDto? Assertion { get; init; }
}

/// <summary>
/// Represents parsed SAML 2.0 metadata for an Identity Provider or Service Provider.
/// </summary>
public sealed record SamlMetadataDto
{
    /// <summary>The entity ID URI from the metadata document.</summary>
    public string EntityId { get; init; } = string.Empty;

    /// <summary>URL of the Single Sign-On service endpoint, if present.</summary>
    public string? SingleSignOnServiceUrl { get; init; }

    /// <summary>URL of the Single Logout service endpoint, if present.</summary>
    public string? SingleLogoutServiceUrl { get; init; }

    /// <summary>URL of the Assertion Consumer Service endpoint, if present.</summary>
    public string? AssertionConsumerServiceUrl { get; init; }

    /// <summary>PEM-encoded X.509 signing certificates declared in the metadata.</summary>
    public List<string> SigningCertificates { get; init; } = [];

    /// <summary>NameID format URN strings declared in the metadata.</summary>
    public List<string> NameIdFormats { get; init; } = [];

    /// <summary>Whether the entity requires AuthnRequests to be signed.</summary>
    public bool WantAuthnRequestsSigned { get; init; }
}

/// <summary>
/// Request payload for building a signed SAML 2.0 assertion on behalf of a user.
/// </summary>
public sealed record SamlAssertionBuildRequest
{
    /// <summary>Unique identifier of the Gatekeeper user being asserted.</summary>
    public Guid UserId { get; init; }

    /// <summary>Audience restriction URI — typically the SP's entity ID.</summary>
    public string Audience { get; init; } = string.Empty;

    /// <summary>SP's ACS URL used as the Recipient in the SubjectConfirmationData.</summary>
    public string Recipient { get; init; } = string.Empty;

    /// <summary>The NameID value that will identify the user in the assertion.</summary>
    public string NameId { get; init; } = string.Empty;

    /// <summary>Format of the NameID value.</summary>
    public SamlNameIdFormat NameIdFormat { get; init; }

    /// <summary>Session index to include in the AuthnStatement for SLO correlation.</summary>
    public string? SessionIndex { get; init; }

    /// <summary>
    /// Additional attributes to include in the AttributeStatement, keyed by attribute name.
    /// Values are lists to support multi-valued SAML attributes.
    /// </summary>
    public Dictionary<string, List<string>> Attributes { get; init; } = [];

    /// <summary>Number of minutes from now that the assertion will remain valid.</summary>
    public int LifetimeMinutes { get; init; }
}

/// <summary>
/// Parameters controlling how a SAML 2.0 response and its assertion are validated.
/// </summary>
public sealed record SamlValidationParameters
{
    /// <summary>The expected audience URI; the assertion must include this in its AudienceRestriction.</summary>
    public string ExpectedAudience { get; init; } = string.Empty;

    /// <summary>The expected Destination URL on the SAML response, if validation is required.</summary>
    public string? ExpectedDestination { get; init; }

    /// <summary>PEM-encoded X.509 certificates trusted to sign the SAML response or assertion.</summary>
    public List<string> TrustedSigningCertificates { get; init; } = [];

    /// <summary>Maximum allowed clock skew when validating NotBefore/NotOnOrAfter conditions.</summary>
    public TimeSpan AllowedClockSkew { get; init; }

    /// <summary>Whether to validate the assertion's NotBefore and NotOnOrAfter lifetime conditions.</summary>
    public bool ValidateLifetime { get; init; } = true;
}
