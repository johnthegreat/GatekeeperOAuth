using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Generates and parses SAML 2.0 metadata XML documents for federation configuration.
/// SP metadata is published so external IdPs can discover Gatekeeper's ACS endpoints and
/// signing certificates. IdP metadata is published so SPs can configure Gatekeeper as their IdP.
/// Uses <see cref="IDistributedCache"/> to cache parsed metadata with a configurable TTL.
/// </summary>
public sealed class SamlMetadataService : ISamlMetadataService
{
    private const string MetadataNamespace = "urn:oasis:names:tc:SAML:2.0:metadata";
    private const string DsigNamespace = "http://www.w3.org/2000/09/xmldsig#";
    private const string SamlProtocolNamespace = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string HttpPostBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    private const string HttpRedirectBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";

    private const string NameIdFormatUnspecified = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
    private const string NameIdFormatEmailAddress = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    private const string NameIdFormatPersistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
    private const string NameIdFormatTransient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";

    private const string MetadataCacheKeyPrefix = "saml:metadata:";
    private static readonly TimeSpan DefaultCacheTtl = TimeSpan.FromHours(1);

    private readonly IKeyManager _keyManager;
    private readonly IKeyEncryptionService _encryption;
    private readonly IDistributedCache _cache;
    private readonly ILogger<SamlMetadataService> _logger;
    private readonly string _baseUrl;

    /// <summary>
    /// Initializes a new instance of <see cref="SamlMetadataService"/>.
    /// </summary>
    /// <param name="keyManager">Key manager for retrieving signing certificates.</param>
    /// <param name="encryption">Service for decrypting private key material at rest.</param>
    /// <param name="cache">Distributed cache for caching parsed metadata.</param>
    /// <param name="logger">Structured logger.</param>
    /// <param name="baseUrl">Base URL of the Gatekeeper instance (e.g., https://auth.example.com).</param>
    public SamlMetadataService(
        IKeyManager keyManager,
        IKeyEncryptionService encryption,
        IDistributedCache cache,
        ILogger<SamlMetadataService> logger,
        string baseUrl)
    {
        _keyManager = keyManager;
        _encryption = encryption;
        _cache = cache;
        _logger = logger;
        _baseUrl = baseUrl.TrimEnd('/');
    }

    /// <inheritdoc />
    public async Task<string> GenerateSpMetadataAsync(Guid tenantId, CancellationToken ct)
    {
        string entityId = $"{_baseUrl}/saml/sp/{tenantId}";
        string acsUrl = $"{_baseUrl}/saml/acs/{tenantId}";

        SigningKey signingKey = await _keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.RS256, ct);
        string certificateBase64 = ExtractCertificateBase64(signingKey);

        var doc = new XmlDocument { PreserveWhitespace = true };

        XmlElement entityDescriptor = doc.CreateElement("md", "EntityDescriptor", MetadataNamespace);
        entityDescriptor.SetAttribute("xmlns:md", MetadataNamespace);
        entityDescriptor.SetAttribute("xmlns:ds", DsigNamespace);
        entityDescriptor.SetAttribute("entityID", entityId);
        entityDescriptor.SetAttribute("ID", "_" + Guid.NewGuid().ToString("N"));
        doc.AppendChild(entityDescriptor);

        // SPSSODescriptor
        XmlElement spDescriptor = doc.CreateElement("md", "SPSSODescriptor", MetadataNamespace);
        spDescriptor.SetAttribute("AuthnRequestsSigned", "true");
        spDescriptor.SetAttribute("WantAssertionsSigned", "true");
        spDescriptor.SetAttribute("protocolSupportEnumeration", SamlProtocolNamespace);
        entityDescriptor.AppendChild(spDescriptor);

        // KeyDescriptor (signing)
        AppendKeyDescriptor(doc, spDescriptor, certificateBase64, "signing");

        // NameIDFormat elements
        AppendNameIdFormats(doc, spDescriptor);

        // AssertionConsumerService (HTTP-POST)
        XmlElement acs = doc.CreateElement("md", "AssertionConsumerService", MetadataNamespace);
        acs.SetAttribute("Binding", HttpPostBinding);
        acs.SetAttribute("Location", acsUrl);
        acs.SetAttribute("index", "0");
        acs.SetAttribute("isDefault", "true");
        spDescriptor.AppendChild(acs);

        // Organization info
        AppendOrganizationElement(doc, entityDescriptor);

        string metadataXml = SerializeDocument(doc);

        _logger.LogInformation(
            "Generated SP metadata for tenant {TenantId} with entity ID {EntityId}",
            tenantId, entityId);

        return metadataXml;
    }

    /// <inheritdoc />
    public async Task<string> GenerateIdpMetadataAsync(Guid tenantId, CancellationToken ct)
    {
        string entityId = $"{_baseUrl}/saml/idp/{tenantId}";
        string ssoUrl = $"{_baseUrl}/saml/sso/{tenantId}";

        SigningKey signingKey = await _keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.RS256, ct);
        string certificateBase64 = ExtractCertificateBase64(signingKey);

        var doc = new XmlDocument { PreserveWhitespace = true };

        XmlElement entityDescriptor = doc.CreateElement("md", "EntityDescriptor", MetadataNamespace);
        entityDescriptor.SetAttribute("xmlns:md", MetadataNamespace);
        entityDescriptor.SetAttribute("xmlns:ds", DsigNamespace);
        entityDescriptor.SetAttribute("entityID", entityId);
        entityDescriptor.SetAttribute("ID", "_" + Guid.NewGuid().ToString("N"));
        doc.AppendChild(entityDescriptor);

        // IDPSSODescriptor
        XmlElement idpDescriptor = doc.CreateElement("md", "IDPSSODescriptor", MetadataNamespace);
        idpDescriptor.SetAttribute("WantAuthnRequestsSigned", "true");
        idpDescriptor.SetAttribute("protocolSupportEnumeration", SamlProtocolNamespace);
        entityDescriptor.AppendChild(idpDescriptor);

        // KeyDescriptor (signing)
        AppendKeyDescriptor(doc, idpDescriptor, certificateBase64, "signing");

        // NameIDFormat elements
        AppendNameIdFormats(doc, idpDescriptor);

        // SingleSignOnService (HTTP-Redirect)
        XmlElement ssoRedirect = doc.CreateElement("md", "SingleSignOnService", MetadataNamespace);
        ssoRedirect.SetAttribute("Binding", HttpRedirectBinding);
        ssoRedirect.SetAttribute("Location", ssoUrl);
        idpDescriptor.AppendChild(ssoRedirect);

        // SingleSignOnService (HTTP-POST)
        XmlElement ssoPost = doc.CreateElement("md", "SingleSignOnService", MetadataNamespace);
        ssoPost.SetAttribute("Binding", HttpPostBinding);
        ssoPost.SetAttribute("Location", ssoUrl);
        idpDescriptor.AppendChild(ssoPost);

        // Organization info
        AppendOrganizationElement(doc, entityDescriptor);

        string metadataXml = SerializeDocument(doc);

        _logger.LogInformation(
            "Generated IdP metadata for tenant {TenantId} with entity ID {EntityId}",
            tenantId, entityId);

        return metadataXml;
    }

    /// <inheritdoc />
    public async Task<SamlMetadataDto> ParseMetadataAsync(string metadataXml, CancellationToken ct)
    {
        // Check cache first using a hash of the metadata XML as the key.
        string cacheKey = MetadataCacheKeyPrefix + ComputeMetadataHash(metadataXml);
        byte[]? cachedBytes = await _cache.GetAsync(cacheKey, ct);
        if (cachedBytes is not null)
        {
            SamlMetadataDto? cached = JsonSerializer.Deserialize<SamlMetadataDto>(cachedBytes);
            if (cached is not null)
            {
                _logger.LogDebug("Returning cached SAML metadata for cache key {CacheKey}", cacheKey);
                return cached;
            }
        }

        // Parse the metadata XML with secure settings.
        var doc = new XmlDocument { PreserveWhitespace = true };
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null
        };

        using (var stringReader = new System.IO.StringReader(metadataXml))
        using (XmlReader reader = XmlReader.Create(stringReader, settings))
        {
            doc.Load(reader);
        }

        var nsManager = new XmlNamespaceManager(doc.NameTable);
        nsManager.AddNamespace("md", MetadataNamespace);
        nsManager.AddNamespace("ds", DsigNamespace);

        // Extract EntityID
        XmlElement? entityDescriptor = doc.DocumentElement;
        if (entityDescriptor is null ||
            entityDescriptor.LocalName != "EntityDescriptor" ||
            entityDescriptor.NamespaceURI != MetadataNamespace)
        {
            throw new InvalidOperationException(
                "SAML metadata XML does not contain a valid EntityDescriptor root element.");
        }

        string entityId = entityDescriptor.GetAttribute("entityID");
        if (string.IsNullOrEmpty(entityId))
        {
            throw new InvalidOperationException("EntityDescriptor is missing the entityID attribute.");
        }

        // Extract SSO endpoints (from IDPSSODescriptor)
        string? ssoUrl = null;
        string? sloUrl = null;
        bool wantAuthnRequestsSigned = false;

        XmlNode? idpDescriptor = entityDescriptor.SelectSingleNode("md:IDPSSODescriptor", nsManager);
        if (idpDescriptor is XmlElement idpElement)
        {
            string? wantSigned = idpElement.GetAttribute("WantAuthnRequestsSigned");
            wantAuthnRequestsSigned = string.Equals(wantSigned, "true", StringComparison.OrdinalIgnoreCase);

            // Prefer HTTP-Redirect binding for SSO, fall back to HTTP-POST.
            XmlNode? ssoRedirectNode = idpElement.SelectSingleNode(
                $"md:SingleSignOnService[@Binding='{HttpRedirectBinding}']", nsManager);
            XmlNode? ssoPostNode = idpElement.SelectSingleNode(
                $"md:SingleSignOnService[@Binding='{HttpPostBinding}']", nsManager);

            ssoUrl = (ssoRedirectNode as XmlElement)?.GetAttribute("Location")
                     ?? (ssoPostNode as XmlElement)?.GetAttribute("Location");

            XmlNode? sloNode = idpElement.SelectSingleNode("md:SingleLogoutService", nsManager);
            sloUrl = (sloNode as XmlElement)?.GetAttribute("Location");
        }

        // Extract ACS endpoint (from SPSSODescriptor)
        string? acsUrl = null;
        XmlNode? spDescriptor = entityDescriptor.SelectSingleNode("md:SPSSODescriptor", nsManager);
        if (spDescriptor is XmlElement spElement)
        {
            XmlNode? acsNode = spElement.SelectSingleNode("md:AssertionConsumerService", nsManager);
            acsUrl = (acsNode as XmlElement)?.GetAttribute("Location");
        }

        // Extract signing certificates
        List<string> signingCertificates = ExtractSigningCertificates(
            entityDescriptor, nsManager);

        // Extract NameID formats
        List<string> nameIdFormats = ExtractNameIdFormats(
            entityDescriptor, nsManager);

        var result = new SamlMetadataDto
        {
            EntityId = entityId,
            SingleSignOnServiceUrl = ssoUrl,
            SingleLogoutServiceUrl = sloUrl,
            AssertionConsumerServiceUrl = acsUrl,
            SigningCertificates = signingCertificates,
            NameIdFormats = nameIdFormats,
            WantAuthnRequestsSigned = wantAuthnRequestsSigned
        };

        // Cache the parsed result.
        byte[] serialized = JsonSerializer.SerializeToUtf8Bytes(result);
        var cacheOptions = new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = DefaultCacheTtl
        };
        await _cache.SetAsync(cacheKey, serialized, cacheOptions, ct);

        _logger.LogInformation(
            "Parsed SAML metadata for entity {EntityId}, found {CertCount} signing certificate(s)",
            entityId, signingCertificates.Count);

        return result;
    }

    // -- Private helpers --------------------------------------------------

    /// <summary>
    /// Extracts the base64-encoded public key from a signing key. For RSA keys, the public key
    /// PEM is converted to DER and then base64-encoded for inclusion in X.509 KeyInfo elements.
    /// </summary>
    private string ExtractCertificateBase64(SigningKey signingKey)
    {
        // The PublicKey field contains PEM-encoded key material.
        // Strip PEM headers/footers and return the raw base64 content.
        string pem = signingKey.PublicKey;
        string base64 = pem
            .Replace("-----BEGIN PUBLIC KEY-----", string.Empty)
            .Replace("-----END PUBLIC KEY-----", string.Empty)
            .Replace("-----BEGIN CERTIFICATE-----", string.Empty)
            .Replace("-----END CERTIFICATE-----", string.Empty)
            .Replace("-----BEGIN RSA PUBLIC KEY-----", string.Empty)
            .Replace("-----END RSA PUBLIC KEY-----", string.Empty)
            .Replace("\r", string.Empty)
            .Replace("\n", string.Empty)
            .Trim();

        return base64;
    }

    /// <summary>
    /// Appends a KeyDescriptor element containing an X.509 certificate to the parent element.
    /// </summary>
    private static void AppendKeyDescriptor(
        XmlDocument doc,
        XmlElement parent,
        string certificateBase64,
        string use)
    {
        XmlElement keyDescriptor = doc.CreateElement("md", "KeyDescriptor", MetadataNamespace);
        keyDescriptor.SetAttribute("use", use);

        XmlElement keyInfo = doc.CreateElement("ds", "KeyInfo", DsigNamespace);

        XmlElement x509Data = doc.CreateElement("ds", "X509Data", DsigNamespace);

        XmlElement x509Certificate = doc.CreateElement("ds", "X509Certificate", DsigNamespace);
        x509Certificate.InnerText = certificateBase64;

        x509Data.AppendChild(x509Certificate);
        keyInfo.AppendChild(x509Data);
        keyDescriptor.AppendChild(keyInfo);
        parent.AppendChild(keyDescriptor);
    }

    /// <summary>
    /// Appends standard SAML NameIDFormat elements to the parent SSO descriptor element.
    /// </summary>
    private static void AppendNameIdFormats(XmlDocument doc, XmlElement parent)
    {
        string[] formats =
        [
            NameIdFormatEmailAddress,
            NameIdFormatPersistent,
            NameIdFormatTransient,
            NameIdFormatUnspecified
        ];

        foreach (string format in formats)
        {
            XmlElement nameIdFormat = doc.CreateElement("md", "NameIDFormat", MetadataNamespace);
            nameIdFormat.InnerText = format;
            parent.AppendChild(nameIdFormat);
        }
    }

    /// <summary>
    /// Appends an Organization element with basic Gatekeeper identification.
    /// </summary>
    private void AppendOrganizationElement(XmlDocument doc, XmlElement parent)
    {
        XmlElement organization = doc.CreateElement("md", "Organization", MetadataNamespace);

        XmlElement orgName = doc.CreateElement("md", "OrganizationName", MetadataNamespace);
        orgName.SetAttribute("xml:lang", "en");
        orgName.InnerText = "Gatekeeper";
        organization.AppendChild(orgName);

        XmlElement orgDisplayName = doc.CreateElement("md", "OrganizationDisplayName", MetadataNamespace);
        orgDisplayName.SetAttribute("xml:lang", "en");
        orgDisplayName.InnerText = "Gatekeeper OAuth/OIDC Server";
        organization.AppendChild(orgDisplayName);

        XmlElement orgUrl = doc.CreateElement("md", "OrganizationURL", MetadataNamespace);
        orgUrl.SetAttribute("xml:lang", "en");
        orgUrl.InnerText = _baseUrl;
        organization.AppendChild(orgUrl);

        parent.AppendChild(organization);
    }

    /// <summary>
    /// Extracts PEM-encoded signing certificates from the metadata XML.
    /// Looks in both IDPSSODescriptor and SPSSODescriptor KeyDescriptor elements.
    /// </summary>
    private static List<string> ExtractSigningCertificates(
        XmlElement entityDescriptor,
        XmlNamespaceManager nsManager)
    {
        var certificates = new List<string>();

        // Search for KeyDescriptor elements with use="signing" or no use attribute (default is both).
        XmlNodeList? keyDescriptors = entityDescriptor.SelectNodes(
            ".//md:KeyDescriptor", nsManager);

        if (keyDescriptors is null)
        {
            return certificates;
        }

        foreach (XmlNode node in keyDescriptors)
        {
            if (node is not XmlElement keyDescriptor)
            {
                continue;
            }

            string use = keyDescriptor.GetAttribute("use");
            // Include if use is "signing" or not specified (default means both signing and encryption).
            if (!string.IsNullOrEmpty(use) &&
                !string.Equals(use, "signing", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            XmlNode? certNode = keyDescriptor.SelectSingleNode(
                "ds:KeyInfo/ds:X509Data/ds:X509Certificate", nsManager);

            if (certNode is null)
            {
                continue;
            }

            string certBase64 = certNode.InnerText.Trim();
            if (!string.IsNullOrEmpty(certBase64))
            {
                // Format as PEM for consistent storage.
                string pem = $"-----BEGIN CERTIFICATE-----\n{certBase64}\n-----END CERTIFICATE-----";
                certificates.Add(pem);
            }
        }

        return certificates;
    }

    /// <summary>
    /// Extracts NameIDFormat URN strings from the metadata XML.
    /// </summary>
    private static List<string> ExtractNameIdFormats(
        XmlElement entityDescriptor,
        XmlNamespaceManager nsManager)
    {
        var formats = new List<string>();

        XmlNodeList? formatNodes = entityDescriptor.SelectNodes(
            ".//md:NameIDFormat", nsManager);

        if (formatNodes is null)
        {
            return formats;
        }

        foreach (XmlNode node in formatNodes)
        {
            string format = node.InnerText.Trim();
            if (!string.IsNullOrEmpty(format))
            {
                formats.Add(format);
            }
        }

        return formats;
    }

    /// <summary>
    /// Serializes an <see cref="XmlDocument"/> to a UTF-8 XML string.
    /// </summary>
    private static string SerializeDocument(XmlDocument doc)
    {
        using var stringWriter = new System.IO.StringWriter();
        using var xmlWriter = XmlWriter.Create(stringWriter, new XmlWriterSettings
        {
            OmitXmlDeclaration = false,
            Indent = true,
            Encoding = Encoding.UTF8
        });
        doc.WriteTo(xmlWriter);
        xmlWriter.Flush();
        return stringWriter.ToString();
    }

    /// <summary>
    /// Computes a SHA-256 hash of the metadata XML for use as a cache key.
    /// </summary>
    private static string ComputeMetadataHash(string metadataXml)
    {
        byte[] hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(metadataXml));
        return Convert.ToHexStringLower(hashBytes);
    }
}
