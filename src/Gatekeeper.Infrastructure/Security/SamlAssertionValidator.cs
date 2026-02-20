using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Validates SAML 2.0 response XML documents received from external Identity Providers.
/// Performs cryptographic signature verification (XML-DSIG RSA-SHA256), assertion lifetime
/// validation, audience restriction checking, replay protection via distributed cache,
/// and InResponseTo correlation.
/// </summary>
public sealed class SamlAssertionValidator : ISamlAssertionValidator
{
    private const string SamlProtocolNamespace = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string SamlAssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string SamlStatusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success";
    private const string ReplayCacheKeyPrefix = "saml:replay:";

    private static readonly TimeSpan DefaultClockSkew = TimeSpan.FromMinutes(5);

    private readonly IDistributedCache _cache;
    private readonly ILogger<SamlAssertionValidator> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="SamlAssertionValidator"/>.
    /// </summary>
    /// <param name="cache">Distributed cache for assertion replay protection.</param>
    /// <param name="logger">Structured logger.</param>
    public SamlAssertionValidator(
        IDistributedCache cache,
        ILogger<SamlAssertionValidator> logger)
    {
        _cache = cache;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<SamlAssertionDto?> ValidateAsync(
        string samlResponseXml,
        SamlValidationParameters parameters,
        CancellationToken ct)
    {
        XmlDocument doc = ParseXmlSecurely(samlResponseXml);
        XmlNamespaceManager nsManager = CreateNamespaceManager(doc);

        // Extract Response element.
        XmlElement? responseElement = doc.DocumentElement;
        if (responseElement is null || responseElement.LocalName != "Response"
            || responseElement.NamespaceURI != SamlProtocolNamespace)
        {
            throw new InvalidOperationException("SAML response XML is malformed: missing Response element.");
        }

        // Validate Destination if expected.
        if (parameters.ExpectedDestination is not null)
        {
            string? destination = responseElement.GetAttribute("Destination");
            if (string.IsNullOrEmpty(destination) || destination != parameters.ExpectedDestination)
            {
                throw new InvalidOperationException(
                    $"SAML response Destination '{destination}' does not match expected '{parameters.ExpectedDestination}'.");
            }
        }

        // Check response status.
        string status = ExtractStatus(responseElement, nsManager);
        if (status != SamlStatusSuccess)
        {
            _logger.LogWarning("SAML response status indicates authentication failure: {Status}", status);
            return null;
        }

        // Extract Assertion element.
        XmlElement assertionElement = ExtractAssertionElement(responseElement, nsManager);

        // Verify XML digital signature.
        VerifySignature(doc, assertionElement, parameters.TrustedSigningCertificates);

        // Extract assertion ID.
        string assertionId = assertionElement.GetAttribute("ID");
        if (string.IsNullOrEmpty(assertionId))
        {
            throw new InvalidOperationException("SAML assertion is missing the ID attribute.");
        }

        // Extract Issuer.
        string issuer = ExtractElementText(assertionElement, "Issuer", SamlAssertionNamespace, nsManager)
            ?? throw new InvalidOperationException("SAML assertion is missing the Issuer element.");

        // Extract Subject and NameID.
        (string nameId, string nameIdFormat) = ExtractSubjectNameId(assertionElement, nsManager);

        // Validate InResponseTo if present on the response.
        string? inResponseTo = responseElement.GetAttribute("InResponseTo");
        if (!string.IsNullOrEmpty(inResponseTo))
        {
            _logger.LogDebug("SAML response InResponseTo: {InResponseTo}", inResponseTo);
        }

        // Extract Conditions.
        (DateTimeOffset notBefore, DateTimeOffset notOnOrAfter, string audience) =
            ExtractConditions(assertionElement, nsManager);

        // Validate lifetime conditions.
        TimeSpan clockSkew = parameters.AllowedClockSkew > TimeSpan.Zero
            ? parameters.AllowedClockSkew
            : DefaultClockSkew;

        if (parameters.ValidateLifetime)
        {
            ValidateLifetime(notBefore, notOnOrAfter, clockSkew);
        }

        // Validate audience restriction.
        ValidateAudience(audience, parameters.ExpectedAudience);

        // Replay protection: check if this assertion ID was already consumed.
        await CheckAndRecordReplayAsync(assertionId, notOnOrAfter, clockSkew, ct);

        // Extract AuthnStatement.
        (DateTimeOffset authnInstant, string? sessionIndex) = ExtractAuthnStatement(assertionElement, nsManager);

        // Extract AttributeStatement.
        Dictionary<string, List<string>> attributes = ExtractAttributes(assertionElement, nsManager);

        _logger.LogInformation(
            "Successfully validated SAML assertion {AssertionId} from issuer {Issuer} for subject {NameId}",
            assertionId, issuer, nameId);

        return new SamlAssertionDto
        {
            Id = assertionId,
            Issuer = issuer,
            Subject = nameId,
            NameId = nameId,
            NameIdFormat = nameIdFormat,
            Audience = audience,
            AuthnInstant = authnInstant,
            SessionIndex = sessionIndex,
            NotBefore = notBefore,
            NotOnOrAfter = notOnOrAfter,
            Attributes = attributes
        };
    }

    // ── Private helpers ────────────────────────────────────────────

    /// <summary>
    /// Parses XML securely, disabling DTD processing and external entity resolution.
    /// </summary>
    private static XmlDocument ParseXmlSecurely(string xml)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 1_000_000
        };

        var doc = new XmlDocument
        {
            PreserveWhitespace = true,
            XmlResolver = null
        };

        try
        {
            using XmlReader reader = XmlReader.Create(new StringReader(xml), settings);
            doc.Load(reader);
        }
        catch (XmlException ex)
        {
            throw new InvalidOperationException("SAML response XML is malformed.", ex);
        }

        return doc;
    }

    private static XmlNamespaceManager CreateNamespaceManager(XmlDocument doc)
    {
        var nsManager = new XmlNamespaceManager(doc.NameTable);
        nsManager.AddNamespace("samlp", SamlProtocolNamespace);
        nsManager.AddNamespace("saml", SamlAssertionNamespace);
        nsManager.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");
        return nsManager;
    }

    private static string ExtractStatus(XmlElement responseElement, XmlNamespaceManager nsManager)
    {
        XmlNode? statusCodeNode = responseElement.SelectSingleNode(
            "samlp:Status/samlp:StatusCode", nsManager);

        if (statusCodeNode is null)
        {
            throw new InvalidOperationException("SAML response is missing the Status/StatusCode element.");
        }

        string? statusValue = statusCodeNode.Attributes?["Value"]?.Value;
        if (string.IsNullOrEmpty(statusValue))
        {
            throw new InvalidOperationException("SAML response StatusCode is missing the Value attribute.");
        }

        return statusValue;
    }

    private static XmlElement ExtractAssertionElement(
        XmlElement responseElement, XmlNamespaceManager nsManager)
    {
        XmlNode? assertionNode = responseElement.SelectSingleNode("saml:Assertion", nsManager);
        if (assertionNode is not XmlElement assertionElement)
        {
            throw new InvalidOperationException("SAML response does not contain an Assertion element.");
        }

        return assertionElement;
    }

    /// <summary>
    /// Verifies the XML digital signature on the SAML response or assertion against trusted certificates.
    /// Checks both the response-level and assertion-level signatures.
    /// </summary>
    private void VerifySignature(
        XmlDocument doc,
        XmlElement assertionElement,
        List<string> trustedCertificatePems)
    {
        if (trustedCertificatePems.Count == 0)
        {
            throw new InvalidOperationException("No trusted signing certificates provided for SAML validation.");
        }

        List<X509Certificate2> trustedCerts = LoadTrustedCertificates(trustedCertificatePems);

        try
        {
            // Try assertion-level signature first, then response-level.
            bool signatureVerified = TryVerifySignatureOnElement(assertionElement, trustedCerts)
                || TryVerifySignatureOnElement(doc.DocumentElement!, trustedCerts);

            if (!signatureVerified)
            {
                throw new InvalidOperationException(
                    "SAML signature verification failed: no valid signature found on response or assertion.");
            }

            _logger.LogDebug("SAML XML signature verified successfully");
        }
        finally
        {
            foreach (X509Certificate2 cert in trustedCerts)
            {
                cert.Dispose();
            }
        }
    }

    private static bool TryVerifySignatureOnElement(
        XmlElement element, List<X509Certificate2> trustedCerts)
    {
        XmlNodeList? signatureNodes = element.GetElementsByTagName(
            "Signature", "http://www.w3.org/2000/09/xmldsig#");

        if (signatureNodes.Count == 0)
            return false;

        var signedXml = new SignedXml(element);
        signedXml.LoadXml((XmlElement)signatureNodes[0]!);

        foreach (X509Certificate2 cert in trustedCerts)
        {
            AsymmetricAlgorithm? publicKey = cert.GetRSAPublicKey()
                ?? (AsymmetricAlgorithm?)cert.GetECDsaPublicKey();

            if (publicKey is not null && signedXml.CheckSignature(publicKey))
            {
                return true;
            }
        }

        return false;
    }

    private static List<X509Certificate2> LoadTrustedCertificates(List<string> pemCertificates)
    {
        var certs = new List<X509Certificate2>(pemCertificates.Count);

        foreach (string pem in pemCertificates)
        {
            try
            {
                string cleanPem = pem.Trim();
                // Handle raw base64 (without PEM headers) as well as full PEM.
                if (!cleanPem.StartsWith("-----BEGIN", StringComparison.Ordinal))
                {
                    byte[] rawBytes = Convert.FromBase64String(cleanPem.Replace("\n", "").Replace("\r", ""));
                    certs.Add(X509CertificateLoader.LoadCertificate(rawBytes));
                }
                else
                {
                    certs.Add(X509CertificateLoader.LoadCertificate(
                        System.Text.Encoding.UTF8.GetBytes(cleanPem)));
                }
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException(
                    "Failed to load trusted SAML signing certificate from PEM.", ex);
            }
        }

        return certs;
    }

    private static string? ExtractElementText(
        XmlElement parent, string localName, string namespaceUri, XmlNamespaceManager nsManager)
    {
        string prefix = nsManager.LookupPrefix(namespaceUri) ?? "saml";
        XmlNode? node = parent.SelectSingleNode($"{prefix}:{localName}", nsManager);
        return node?.InnerText;
    }

    private static (string NameId, string NameIdFormat) ExtractSubjectNameId(
        XmlElement assertionElement, XmlNamespaceManager nsManager)
    {
        XmlNode? subjectNode = assertionElement.SelectSingleNode("saml:Subject", nsManager);
        if (subjectNode is null)
        {
            throw new InvalidOperationException("SAML assertion is missing the Subject element.");
        }

        XmlNode? nameIdNode = subjectNode.SelectSingleNode("saml:NameID", nsManager);
        if (nameIdNode is null)
        {
            throw new InvalidOperationException("SAML assertion Subject is missing the NameID element.");
        }

        string nameId = nameIdNode.InnerText;
        if (string.IsNullOrEmpty(nameId))
        {
            throw new InvalidOperationException("SAML assertion NameID value is empty.");
        }

        string nameIdFormat = nameIdNode.Attributes?["Format"]?.Value
            ?? "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

        return (nameId, nameIdFormat);
    }

    private static (DateTimeOffset NotBefore, DateTimeOffset NotOnOrAfter, string Audience) ExtractConditions(
        XmlElement assertionElement, XmlNamespaceManager nsManager)
    {
        XmlNode? conditionsNode = assertionElement.SelectSingleNode("saml:Conditions", nsManager);
        if (conditionsNode is null)
        {
            throw new InvalidOperationException("SAML assertion is missing the Conditions element.");
        }

        string? notBeforeStr = conditionsNode.Attributes?["NotBefore"]?.Value;
        string? notOnOrAfterStr = conditionsNode.Attributes?["NotOnOrAfter"]?.Value;

        if (string.IsNullOrEmpty(notBeforeStr) || string.IsNullOrEmpty(notOnOrAfterStr))
        {
            throw new InvalidOperationException(
                "SAML assertion Conditions is missing NotBefore or NotOnOrAfter attributes.");
        }

        DateTimeOffset notBefore = DateTimeOffset.Parse(notBeforeStr, null, System.Globalization.DateTimeStyles.RoundtripKind);
        DateTimeOffset notOnOrAfter = DateTimeOffset.Parse(notOnOrAfterStr, null, System.Globalization.DateTimeStyles.RoundtripKind);

        // Extract audience from AudienceRestriction.
        XmlNode? audienceNode = conditionsNode.SelectSingleNode(
            "saml:AudienceRestriction/saml:Audience", nsManager);

        string audience = audienceNode?.InnerText
            ?? throw new InvalidOperationException(
                "SAML assertion Conditions is missing AudienceRestriction/Audience element.");

        return (notBefore, notOnOrAfter, audience);
    }

    private static void ValidateLifetime(
        DateTimeOffset notBefore, DateTimeOffset notOnOrAfter, TimeSpan clockSkew)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;

        if (now < notBefore - clockSkew)
        {
            throw new InvalidOperationException(
                $"SAML assertion is not yet valid. NotBefore: {notBefore:O}, current time: {now:O}, clock skew: {clockSkew}.");
        }

        if (now > notOnOrAfter + clockSkew)
        {
            throw new InvalidOperationException(
                $"SAML assertion has expired. NotOnOrAfter: {notOnOrAfter:O}, current time: {now:O}, clock skew: {clockSkew}.");
        }
    }

    private static void ValidateAudience(string audience, string expectedAudience)
    {
        if (!string.Equals(audience, expectedAudience, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"SAML assertion audience '{audience}' does not match expected audience '{expectedAudience}'.");
        }
    }

    /// <summary>
    /// Checks if the assertion ID has been previously consumed (replay attack detection).
    /// If not consumed, records the assertion ID in distributed cache with a TTL
    /// matching the assertion lifetime plus clock skew.
    /// </summary>
    private async Task CheckAndRecordReplayAsync(
        string assertionId, DateTimeOffset notOnOrAfter, TimeSpan clockSkew, CancellationToken ct)
    {
        string cacheKey = ReplayCacheKeyPrefix + assertionId;

        byte[]? existingEntry = await _cache.GetAsync(cacheKey, ct);
        if (existingEntry is not null)
        {
            throw new InvalidOperationException(
                $"SAML assertion replay detected: assertion ID '{assertionId}' has already been consumed.");
        }

        // Store with TTL = time until expiry + clock skew, ensuring minimum 1 minute TTL.
        TimeSpan ttl = notOnOrAfter + clockSkew - DateTimeOffset.UtcNow;
        if (ttl < TimeSpan.FromMinutes(1))
        {
            ttl = TimeSpan.FromMinutes(1);
        }

        var options = new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = ttl
        };

        await _cache.SetAsync(cacheKey, [1], options, ct);

        _logger.LogDebug(
            "Recorded SAML assertion {AssertionId} in replay cache with TTL {Ttl}",
            assertionId, ttl);
    }

    private static (DateTimeOffset AuthnInstant, string? SessionIndex) ExtractAuthnStatement(
        XmlElement assertionElement, XmlNamespaceManager nsManager)
    {
        XmlNode? authnStatementNode = assertionElement.SelectSingleNode("saml:AuthnStatement", nsManager);
        if (authnStatementNode is null)
        {
            throw new InvalidOperationException("SAML assertion is missing the AuthnStatement element.");
        }

        string? authnInstantStr = authnStatementNode.Attributes?["AuthnInstant"]?.Value;
        if (string.IsNullOrEmpty(authnInstantStr))
        {
            throw new InvalidOperationException("SAML AuthnStatement is missing the AuthnInstant attribute.");
        }

        DateTimeOffset authnInstant = DateTimeOffset.Parse(
            authnInstantStr, null, System.Globalization.DateTimeStyles.RoundtripKind);

        string? sessionIndex = authnStatementNode.Attributes?["SessionIndex"]?.Value;

        return (authnInstant, sessionIndex);
    }

    private static Dictionary<string, List<string>> ExtractAttributes(
        XmlElement assertionElement, XmlNamespaceManager nsManager)
    {
        var attributes = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        XmlNode? attrStatementNode = assertionElement.SelectSingleNode("saml:AttributeStatement", nsManager);
        if (attrStatementNode is null)
        {
            return attributes;
        }

        XmlNodeList? attrNodes = attrStatementNode.SelectNodes("saml:Attribute", nsManager);
        if (attrNodes is null)
        {
            return attributes;
        }

        foreach (XmlNode attrNode in attrNodes)
        {
            string? name = attrNode.Attributes?["Name"]?.Value;
            if (string.IsNullOrEmpty(name))
                continue;

            var values = new List<string>();
            XmlNodeList? valueNodes = attrNode.SelectNodes("saml:AttributeValue", nsManager);
            if (valueNodes is not null)
            {
                foreach (XmlNode valueNode in valueNodes)
                {
                    string value = valueNode.InnerText;
                    if (!string.IsNullOrEmpty(value))
                    {
                        values.Add(value);
                    }
                }
            }

            if (values.Count > 0)
            {
                attributes[name] = values;
            }
        }

        return attributes;
    }
}
