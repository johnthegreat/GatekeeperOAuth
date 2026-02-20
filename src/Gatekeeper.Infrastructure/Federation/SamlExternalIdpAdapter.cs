using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Xml;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Federation;

/// <summary>
/// SAML 2.0 external identity provider adapter. Initiates SAML AuthnRequests via
/// HTTP-Redirect (deflate encoding) or HTTP-POST binding and processes SAML responses
/// at the Assertion Consumer Service endpoint by delegating to <see cref="ISamlAssertionValidator"/>.
/// </summary>
public sealed class SamlExternalIdpAdapter : IExternalIdpAdapter
{
    private const string SamlProtocolNamespace = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string SamlAssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string HttpPostBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    private const string HttpRedirectBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";

    private readonly ISamlAssertionValidator _assertionValidator;
    private readonly IEnumerable<IClaimMapper> _claimMappers;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<SamlExternalIdpAdapter> _logger;

    /// <inheritdoc />
    public string ProtocolType => "saml";

    /// <summary>
    /// Initializes a new instance of <see cref="SamlExternalIdpAdapter"/>.
    /// </summary>
    /// <param name="assertionValidator">Validator for SAML 2.0 response/assertion verification.</param>
    /// <param name="claimMappers">Registered claim mappers for provider-specific claim transformation.</param>
    /// <param name="eventPublisher">Domain event publisher.</param>
    /// <param name="logger">Structured logger.</param>
    public SamlExternalIdpAdapter(
        ISamlAssertionValidator assertionValidator,
        IEnumerable<IClaimMapper> claimMappers,
        IEventPublisher eventPublisher,
        ILogger<SamlExternalIdpAdapter> logger)
    {
        _assertionValidator = assertionValidator;
        _claimMappers = claimMappers;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<string> GetAuthorizationUrlAsync(
        IdentityProvider provider,
        string state,
        string redirectUri,
        CancellationToken ct)
    {
        SamlIdpConfig config = ParseSamlConfiguration(provider.Configuration);

        string authnRequestId = "_" + Guid.NewGuid().ToString("N");
        DateTimeOffset issueInstant = DateTimeOffset.UtcNow;

        // Build AuthnRequest XML.
        string authnRequestXml = BuildAuthnRequestXml(
            authnRequestId, issueInstant, config.SingleSignOnServiceUrl,
            redirectUri, config.EntityId, config.SpEntityId);

        // Publish domain event for the AuthnRequest.
        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.SamlAuthnRequestReceived,
            TenantId: provider.TenantId,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "IdentityProvider",
            TargetId: provider.Id.ToString(),
            Timestamp: issueInstant,
            CorrelationId: authnRequestId,
            Data: new Dictionary<string, object>
            {
                ["provider_name"] = provider.Name,
                ["sso_url"] = config.SingleSignOnServiceUrl,
                ["binding"] = config.SamlBinding.ToString()
            }
        ), ct);

        if (config.SamlBinding == SamlBinding.HttpRedirect)
        {
            return BuildHttpRedirectUrl(
                config.SingleSignOnServiceUrl, authnRequestXml, state);
        }

        // For HTTP-POST, return a URL with the encoded parameters.
        // The controller layer will use this to render an auto-submitting HTML form.
        return BuildHttpPostUrl(
            config.SingleSignOnServiceUrl, authnRequestXml, state);
    }

    /// <inheritdoc />
    public async Task<ExternalAuthResult> HandleCallbackAsync(
        IdentityProvider provider,
        IDictionary<string, string> parameters,
        CancellationToken ct)
    {
        // Extract SAMLResponse from callback parameters.
        if (!parameters.TryGetValue("SAMLResponse", out string? samlResponseBase64) ||
            string.IsNullOrEmpty(samlResponseBase64))
        {
            _logger.LogWarning(
                "SAML callback from provider {Provider} missing SAMLResponse parameter",
                provider.Name);
            return new ExternalAuthResult(
                false, string.Empty,
                Error: "Missing SAMLResponse parameter",
                ProviderName: provider.Name);
        }

        SamlIdpConfig config = ParseSamlConfiguration(provider.Configuration);

        // Decode the base64 SAML response.
        string samlResponseXml;
        try
        {
            byte[] responseBytes = Convert.FromBase64String(samlResponseBase64);
            samlResponseXml = Encoding.UTF8.GetString(responseBytes);
        }
        catch (FormatException ex)
        {
            _logger.LogWarning(ex,
                "Failed to decode base64 SAMLResponse from provider {Provider}",
                provider.Name);
            return new ExternalAuthResult(
                false, string.Empty,
                Error: "Invalid SAMLResponse encoding",
                ProviderName: provider.Name);
        }

        // Build validation parameters.
        var validationParameters = new SamlValidationParameters
        {
            ExpectedAudience = config.SpEntityId,
            ExpectedDestination = config.AssertionConsumerServiceUrl,
            TrustedSigningCertificates = [config.SigningCertificatePem],
            AllowedClockSkew = TimeSpan.FromMinutes(5),
            ValidateLifetime = true
        };

        // Validate the SAML response and assertion.
        SamlAssertionDto? assertion;
        try
        {
            assertion = await _assertionValidator.ValidateAsync(
                samlResponseXml, validationParameters, ct);
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex,
                "SAML assertion validation failed for provider {Provider}: {Error}",
                provider.Name, ex.Message);
            return new ExternalAuthResult(
                false, string.Empty,
                Error: $"SAML assertion validation failed: {ex.Message}",
                ProviderName: provider.Name);
        }

        if (assertion is null)
        {
            _logger.LogWarning(
                "SAML authentication failed for provider {Provider}: IdP returned non-success status",
                provider.Name);
            return new ExternalAuthResult(
                false, string.Empty,
                Error: "SAML authentication failed at the identity provider",
                ProviderName: provider.Name);
        }

        // Publish assertion validated event.
        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.SamlAssertionValidated,
            TenantId: provider.TenantId,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "IdentityProvider",
            TargetId: provider.Id.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: assertion.Id,
            Data: new Dictionary<string, object>
            {
                ["provider_name"] = provider.Name,
                ["subject"] = assertion.Subject,
                ["issuer"] = assertion.Issuer,
                ["name_id"] = assertion.NameId,
                ["session_index"] = assertion.SessionIndex ?? string.Empty
            }
        ), ct);

        // Map claims from assertion attributes.
        ExternalAuthResult result = MapAssertionToClaims(provider, assertion, config);

        _logger.LogInformation(
            "Successfully authenticated subject {Subject} via SAML provider {Provider}",
            result.Subject, provider.Name);

        return result;
    }

    // -- Private helpers --------------------------------------------------

    /// <summary>
    /// Builds a SAML 2.0 AuthnRequest XML document.
    /// </summary>
    private static string BuildAuthnRequestXml(
        string id,
        DateTimeOffset issueInstant,
        string destination,
        string assertionConsumerServiceUrl,
        string idpEntityId,
        string spEntityId)
    {
        var doc = new XmlDocument { PreserveWhitespace = true };

        XmlElement authnRequest = doc.CreateElement("samlp", "AuthnRequest", SamlProtocolNamespace);
        authnRequest.SetAttribute("xmlns:samlp", SamlProtocolNamespace);
        authnRequest.SetAttribute("xmlns:saml", SamlAssertionNamespace);
        authnRequest.SetAttribute("ID", id);
        authnRequest.SetAttribute("Version", "2.0");
        authnRequest.SetAttribute("IssueInstant", issueInstant.UtcDateTime.ToString("o"));
        authnRequest.SetAttribute("Destination", destination);
        authnRequest.SetAttribute("AssertionConsumerServiceURL", assertionConsumerServiceUrl);
        authnRequest.SetAttribute("ProtocolBinding", HttpPostBinding);
        doc.AppendChild(authnRequest);

        // Issuer
        XmlElement issuer = doc.CreateElement("saml", "Issuer", SamlAssertionNamespace);
        issuer.InnerText = spEntityId;
        authnRequest.AppendChild(issuer);

        // NameIDPolicy
        XmlElement nameIdPolicy = doc.CreateElement("samlp", "NameIDPolicy", SamlProtocolNamespace);
        nameIdPolicy.SetAttribute("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified");
        nameIdPolicy.SetAttribute("AllowCreate", "true");
        authnRequest.AppendChild(nameIdPolicy);

        using var stringWriter = new System.IO.StringWriter();
        using var xmlWriter = XmlWriter.Create(stringWriter, new XmlWriterSettings
        {
            OmitXmlDeclaration = true,
            Indent = false,
            Encoding = Encoding.UTF8
        });
        doc.WriteTo(xmlWriter);
        xmlWriter.Flush();
        return stringWriter.ToString();
    }

    /// <summary>
    /// Builds an HTTP-Redirect binding URL with deflate-encoded and URL-encoded SAML AuthnRequest.
    /// Per SAML 2.0 Bindings specification section 3.4.4.1.
    /// </summary>
    private static string BuildHttpRedirectUrl(
        string ssoUrl,
        string authnRequestXml,
        string relayState)
    {
        byte[] xmlBytes = Encoding.UTF8.GetBytes(authnRequestXml);

        // Deflate compress (raw deflate, no zlib header).
        byte[] deflatedBytes;
        using (var memoryStream = new MemoryStream())
        {
            using (var deflateStream = new DeflateStream(memoryStream, CompressionLevel.Optimal, leaveOpen: true))
            {
                deflateStream.Write(xmlBytes, 0, xmlBytes.Length);
            }

            deflatedBytes = memoryStream.ToArray();
        }

        string base64 = Convert.ToBase64String(deflatedBytes);
        string urlEncoded = Uri.EscapeDataString(base64);

        string separator = ssoUrl.Contains('?') ? "&" : "?";
        string url = $"{ssoUrl}{separator}SAMLRequest={urlEncoded}";

        if (!string.IsNullOrEmpty(relayState))
        {
            url += $"&RelayState={Uri.EscapeDataString(relayState)}";
        }

        return url;
    }

    /// <summary>
    /// Builds a URL for HTTP-POST binding. The SAMLRequest and RelayState are appended
    /// as query parameters containing base64-encoded values. The consuming controller
    /// renders these into an auto-submitting HTML form.
    /// </summary>
    private static string BuildHttpPostUrl(
        string ssoUrl,
        string authnRequestXml,
        string relayState)
    {
        string base64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(authnRequestXml));
        string separator = ssoUrl.Contains('?') ? "&" : "?";
        string url = $"{ssoUrl}{separator}SAMLRequest={Uri.EscapeDataString(base64)}";

        if (!string.IsNullOrEmpty(relayState))
        {
            url += $"&RelayState={Uri.EscapeDataString(relayState)}";
        }

        return url;
    }

    /// <summary>
    /// Maps a validated SAML assertion to an <see cref="ExternalAuthResult"/> by extracting
    /// subject, email, and display name from assertion attributes using claim mappers.
    /// </summary>
    private ExternalAuthResult MapAssertionToClaims(
        IdentityProvider provider,
        SamlAssertionDto assertion,
        SamlIdpConfig config)
    {
        // Build raw claims dictionary from assertion attributes.
        var rawClaims = new Dictionary<string, object>();
        foreach (KeyValuePair<string, List<string>> kvp in assertion.Attributes)
        {
            if (kvp.Value.Count == 1)
            {
                rawClaims[kvp.Key] = kvp.Value[0];
            }
            else if (kvp.Value.Count > 1)
            {
                rawClaims[kvp.Key] = kvp.Value;
            }
        }

        // Always include subject / NameID as claims.
        rawClaims["sub"] = assertion.Subject;
        rawClaims["name_id"] = assertion.NameId;
        rawClaims["name_id_format"] = assertion.NameIdFormat;
        rawClaims["issuer"] = assertion.Issuer;

        if (assertion.SessionIndex is not null)
        {
            rawClaims["session_index"] = assertion.SessionIndex;
        }

        // Apply configured attribute mappings from the IdP config, if present.
        if (!string.IsNullOrEmpty(config.AttributeMappingsJson))
        {
            ApplyAttributeMappings(rawClaims, config.AttributeMappingsJson);
        }

        // Use claim mapper if one is registered for this provider.
        IClaimMapper? mapper = _claimMappers.FirstOrDefault(m =>
                string.Equals(m.ProviderName, provider.Name, StringComparison.OrdinalIgnoreCase))
            ?? _claimMappers.FirstOrDefault(m =>
                string.Equals(m.ProviderName, "default", StringComparison.OrdinalIgnoreCase));

        MappedClaims mapped;
        if (mapper is not null)
        {
            mapped = mapper.MapClaims(rawClaims);
            _logger.LogDebug("Used claim mapper {Mapper} for SAML provider {Provider}",
                mapper.ProviderName, provider.Name);
        }
        else
        {
            // Inline fallback: use NameID as subject, look for common email/name attributes.
            string subject = assertion.NameId;
            string? email = TryGetClaimValue(rawClaims, "email")
                            ?? TryGetClaimValue(rawClaims,
                                "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress");
            string? name = TryGetClaimValue(rawClaims, "displayName")
                           ?? TryGetClaimValue(rawClaims,
                               "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name");

            mapped = new MappedClaims(subject, email, name);
        }

        // Convert raw claims to string dictionary.
        var claimsDict = rawClaims.ToDictionary(
            kvp => kvp.Key,
            kvp => kvp.Value?.ToString() ?? string.Empty);

        return new ExternalAuthResult(
            Success: true,
            Subject: mapped.Subject,
            Email: mapped.Email,
            DisplayName: mapped.Name,
            Claims: claimsDict,
            ProviderName: provider.Name);
    }

    /// <summary>
    /// Applies attribute name mappings from the IdP configuration JSON to the raw claims dictionary.
    /// Maps SAML attribute names to Gatekeeper's standard claim names.
    /// </summary>
    private static void ApplyAttributeMappings(
        Dictionary<string, object> rawClaims,
        string attributeMappingsJson)
    {
        Dictionary<string, string>? mappings;
        try
        {
            mappings = JsonSerializer.Deserialize<Dictionary<string, string>>(attributeMappingsJson);
        }
        catch (JsonException)
        {
            return;
        }

        if (mappings is null)
        {
            return;
        }

        foreach (KeyValuePair<string, string> mapping in mappings)
        {
            // mapping.Key is the target Gatekeeper claim name.
            // mapping.Value is the source SAML attribute name.
            if (rawClaims.TryGetValue(mapping.Value, out object? value) &&
                !rawClaims.ContainsKey(mapping.Key))
            {
                rawClaims[mapping.Key] = value;
            }
        }
    }

    /// <summary>
    /// Attempts to retrieve a string value from the raw claims dictionary.
    /// </summary>
    private static string? TryGetClaimValue(Dictionary<string, object> claims, string key)
    {
        if (claims.TryGetValue(key, out object? value))
        {
            return value?.ToString();
        }

        return null;
    }

    /// <summary>
    /// Parses the SAML IdP configuration from the IdentityProvider.Configuration JSON blob.
    /// </summary>
    private static SamlIdpConfig ParseSamlConfiguration(string json)
    {
        return JsonSerializer.Deserialize<SamlIdpConfig>(json)
               ?? throw new InvalidOperationException("Failed to parse SAML provider configuration.");
    }
}

/// <summary>
/// Strongly-typed model for the IdentityProvider.Configuration JSON blob
/// when ProviderType is SAML.
/// </summary>
internal sealed class SamlIdpConfig
{
    /// <summary>The IdP's unique entity ID URI.</summary>
    [System.Text.Json.Serialization.JsonPropertyName("entity_id")]
    public string EntityId { get; set; } = string.Empty;

    /// <summary>Gatekeeper's entity ID as a Service Provider.</summary>
    [System.Text.Json.Serialization.JsonPropertyName("sp_entity_id")]
    public string SpEntityId { get; set; } = string.Empty;

    /// <summary>URL of the IdP's Single Sign-On service endpoint.</summary>
    [System.Text.Json.Serialization.JsonPropertyName("single_sign_on_service_url")]
    public string SingleSignOnServiceUrl { get; set; } = string.Empty;

    /// <summary>URL of the IdP's Single Logout Service endpoint.</summary>
    [System.Text.Json.Serialization.JsonPropertyName("single_logout_service_url")]
    public string? SingleLogoutServiceUrl { get; set; }

    /// <summary>PEM-encoded X.509 certificate for verifying SAML response signatures.</summary>
    [System.Text.Json.Serialization.JsonPropertyName("signing_certificate_pem")]
    public string SigningCertificatePem { get; set; } = string.Empty;

    /// <summary>SAML binding type for AuthnRequests (HTTP-POST or HTTP-Redirect).</summary>
    [System.Text.Json.Serialization.JsonPropertyName("saml_binding")]
    public SamlBinding SamlBinding { get; set; }

    /// <summary>Gatekeeper's ACS URL where SAML responses should be sent.</summary>
    [System.Text.Json.Serialization.JsonPropertyName("assertion_consumer_service_url")]
    public string AssertionConsumerServiceUrl { get; set; } = string.Empty;

    /// <summary>JSON dictionary mapping SAML attribute names to Gatekeeper claim types.</summary>
    [System.Text.Json.Serialization.JsonPropertyName("attribute_mappings")]
    public string? AttributeMappingsJson { get; set; }
}
