using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Builds and signs SAML 2.0 assertions on behalf of Gatekeeper acting as an Identity Provider.
/// Produces assertions conforming to the OASIS SAML 2.0 Assertions and Protocols specification,
/// signed using XML Digital Signature (RSA-SHA256) with Gatekeeper's active signing key.
/// </summary>
public sealed class SamlAssertionBuilder : ISamlAssertionBuilder
{
    private const string SamlProtocolNamespace = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string SamlAssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string BearerConfirmationMethod = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
    private const string SamlStatusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success";
    private const string PasswordAuthnContext =
        "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";

    private const int DefaultLifetimeMinutes = 5;

    private readonly IKeyManager _keyManager;
    private readonly IKeyEncryptionService _encryption;
    private readonly string _issuerEntityId;
    private readonly ILogger<SamlAssertionBuilder> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="SamlAssertionBuilder"/>.
    /// </summary>
    /// <param name="keyManager">Key manager for retrieving the active signing key.</param>
    /// <param name="encryption">Service for decrypting private key material at rest.</param>
    /// <param name="issuerEntityId">Gatekeeper's SAML entity ID used as the Issuer value.</param>
    /// <param name="logger">Structured logger.</param>
    public SamlAssertionBuilder(
        IKeyManager keyManager,
        IKeyEncryptionService encryption,
        string issuerEntityId,
        ILogger<SamlAssertionBuilder> logger)
    {
        _keyManager = keyManager;
        _encryption = encryption;
        _issuerEntityId = issuerEntityId;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<string> BuildAssertionAsync(SamlAssertionBuildRequest request, CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        int lifetimeMinutes = request.LifetimeMinutes > 0 ? request.LifetimeMinutes : DefaultLifetimeMinutes;
        DateTimeOffset notOnOrAfter = now.AddMinutes(lifetimeMinutes);

        string assertionId = "_" + Guid.NewGuid().ToString("N");
        string responseId = "_" + Guid.NewGuid().ToString("N");

        // Build the Assertion XML document.
        XmlDocument assertionDoc = BuildAssertionXml(
            assertionId, now, notOnOrAfter, request);

        // Sign the assertion.
        SigningKey signingKey = await _keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.RS256, ct);
        byte[] privateKeyBytes = _encryption.Decrypt(signingKey.EncryptedPrivateKey);
        try
        {
            SignAssertionElement(assertionDoc, assertionDoc.DocumentElement!, privateKeyBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKeyBytes);
        }

        // Wrap the signed assertion in a SAML Response envelope.
        XmlDocument responseDoc = BuildResponseEnvelope(
            responseId, now, request.Recipient, assertionDoc.DocumentElement!);

        // Serialize to string, then base64-encode for HTTP-POST binding.
        string responseXml;
        using (var stringWriter = new System.IO.StringWriter())
        using (var xmlWriter = XmlWriter.Create(stringWriter, new XmlWriterSettings
        {
            OmitXmlDeclaration = false,
            Indent = false,
            Encoding = System.Text.Encoding.UTF8
        }))
        {
            responseDoc.WriteTo(xmlWriter);
            xmlWriter.Flush();
            responseXml = stringWriter.ToString();
        }

        string base64Response = Convert.ToBase64String(
            System.Text.Encoding.UTF8.GetBytes(responseXml));

        _logger.LogInformation(
            "Built signed SAML assertion {AssertionId} for user {UserId}, audience {Audience}, lifetime {LifetimeMinutes}min",
            assertionId, request.UserId, request.Audience, lifetimeMinutes);

        return base64Response;
    }

    // ── Private helpers ────────────────────────────────────────────

    /// <summary>
    /// Builds the SAML 2.0 Assertion XML element with Subject, Conditions, AuthnStatement,
    /// and AttributeStatement.
    /// </summary>
    private XmlDocument BuildAssertionXml(
        string assertionId,
        DateTimeOffset issueInstant,
        DateTimeOffset notOnOrAfter,
        SamlAssertionBuildRequest request)
    {
        var doc = new XmlDocument { PreserveWhitespace = true };
        XmlElement assertion = doc.CreateElement("saml", "Assertion", SamlAssertionNamespace);
        assertion.SetAttribute("xmlns:saml", SamlAssertionNamespace);
        assertion.SetAttribute("ID", assertionId);
        assertion.SetAttribute("Version", "2.0");
        assertion.SetAttribute("IssueInstant", issueInstant.UtcDateTime.ToString("o"));
        doc.AppendChild(assertion);

        // Issuer
        XmlElement issuer = doc.CreateElement("saml", "Issuer", SamlAssertionNamespace);
        issuer.InnerText = _issuerEntityId;
        assertion.AppendChild(issuer);

        // Subject
        XmlElement subject = BuildSubjectElement(doc, request, notOnOrAfter);
        assertion.AppendChild(subject);

        // Conditions
        XmlElement conditions = BuildConditionsElement(doc, issueInstant, notOnOrAfter, request.Audience);
        assertion.AppendChild(conditions);

        // AuthnStatement
        XmlElement authnStatement = BuildAuthnStatementElement(doc, issueInstant, request.SessionIndex);
        assertion.AppendChild(authnStatement);

        // AttributeStatement (only if there are attributes)
        if (request.Attributes.Count > 0)
        {
            XmlElement attrStatement = BuildAttributeStatementElement(doc, request.Attributes);
            assertion.AppendChild(attrStatement);
        }

        return doc;
    }

    private static XmlElement BuildSubjectElement(
        XmlDocument doc,
        SamlAssertionBuildRequest request,
        DateTimeOffset notOnOrAfter)
    {
        XmlElement subject = doc.CreateElement("saml", "Subject", SamlAssertionNamespace);

        // NameID
        XmlElement nameId = doc.CreateElement("saml", "NameID", SamlAssertionNamespace);
        nameId.SetAttribute("Format", MapNameIdFormat(request.NameIdFormat));
        nameId.InnerText = request.NameId;
        subject.AppendChild(nameId);

        // SubjectConfirmation (Bearer)
        XmlElement subjectConfirmation = doc.CreateElement("saml", "SubjectConfirmation", SamlAssertionNamespace);
        subjectConfirmation.SetAttribute("Method", BearerConfirmationMethod);

        XmlElement subjectConfirmationData = doc.CreateElement(
            "saml", "SubjectConfirmationData", SamlAssertionNamespace);
        subjectConfirmationData.SetAttribute("Recipient", request.Recipient);
        subjectConfirmationData.SetAttribute("NotOnOrAfter", notOnOrAfter.UtcDateTime.ToString("o"));

        // InResponseTo is set if a SessionIndex was provided (correlation with AuthnRequest).
        if (request.SessionIndex is not null)
        {
            subjectConfirmationData.SetAttribute("InResponseTo", request.SessionIndex);
        }

        subjectConfirmation.AppendChild(subjectConfirmationData);
        subject.AppendChild(subjectConfirmation);

        return subject;
    }

    private static XmlElement BuildConditionsElement(
        XmlDocument doc,
        DateTimeOffset notBefore,
        DateTimeOffset notOnOrAfter,
        string audience)
    {
        XmlElement conditions = doc.CreateElement("saml", "Conditions", SamlAssertionNamespace);
        conditions.SetAttribute("NotBefore", notBefore.UtcDateTime.ToString("o"));
        conditions.SetAttribute("NotOnOrAfter", notOnOrAfter.UtcDateTime.ToString("o"));

        XmlElement audienceRestriction = doc.CreateElement(
            "saml", "AudienceRestriction", SamlAssertionNamespace);

        XmlElement audienceElement = doc.CreateElement("saml", "Audience", SamlAssertionNamespace);
        audienceElement.InnerText = audience;
        audienceRestriction.AppendChild(audienceElement);

        conditions.AppendChild(audienceRestriction);

        return conditions;
    }

    private static XmlElement BuildAuthnStatementElement(
        XmlDocument doc,
        DateTimeOffset authnInstant,
        string? sessionIndex)
    {
        XmlElement authnStatement = doc.CreateElement("saml", "AuthnStatement", SamlAssertionNamespace);
        authnStatement.SetAttribute("AuthnInstant", authnInstant.UtcDateTime.ToString("o"));

        if (sessionIndex is not null)
        {
            authnStatement.SetAttribute("SessionIndex", sessionIndex);
        }
        else
        {
            // Generate a session index if not provided.
            authnStatement.SetAttribute("SessionIndex", "_" + Guid.NewGuid().ToString("N"));
        }

        XmlElement authnContext = doc.CreateElement("saml", "AuthnContext", SamlAssertionNamespace);
        XmlElement authnContextClassRef = doc.CreateElement(
            "saml", "AuthnContextClassRef", SamlAssertionNamespace);
        authnContextClassRef.InnerText = PasswordAuthnContext;
        authnContext.AppendChild(authnContextClassRef);
        authnStatement.AppendChild(authnContext);

        return authnStatement;
    }

    private static XmlElement BuildAttributeStatementElement(
        XmlDocument doc,
        Dictionary<string, List<string>> attributes)
    {
        XmlElement attrStatement = doc.CreateElement("saml", "AttributeStatement", SamlAssertionNamespace);

        foreach (KeyValuePair<string, List<string>> kvp in attributes)
        {
            XmlElement attribute = doc.CreateElement("saml", "Attribute", SamlAssertionNamespace);
            attribute.SetAttribute("Name", kvp.Key);
            attribute.SetAttribute("NameFormat", "urn:oasis:names:tc:SAML:2.0:attrname-format:uri");

            foreach (string value in kvp.Value)
            {
                XmlElement attrValue = doc.CreateElement("saml", "AttributeValue", SamlAssertionNamespace);
                attrValue.SetAttribute("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance");
                attrValue.SetAttribute("xsi:type", "xs:string");
                attrValue.InnerText = value;
                attribute.AppendChild(attrValue);
            }

            attrStatement.AppendChild(attribute);
        }

        return attrStatement;
    }

    /// <summary>
    /// Signs the Assertion element in-place using enveloped XML Digital Signature (RSA-SHA256).
    /// The signature is inserted as a child of the Assertion element, after the Issuer element.
    /// </summary>
    private static void SignAssertionElement(
        XmlDocument doc,
        XmlElement assertionElement,
        byte[] privateKeyBytes)
    {
        using RSA rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(privateKeyBytes, out _);

        var signedXml = new SignedXml(assertionElement)
        {
            SigningKey = rsa
        };

        // Create reference to the assertion (enveloped signature).
        string assertionId = assertionElement.GetAttribute("ID");
        var reference = new Reference("#" + assertionId);
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        reference.DigestMethod = "http://www.w3.org/2001/04/xmlenc#sha256";
        signedXml.AddReference(reference);

        // Use RSA-SHA256 signing method.
        signedXml.SignedInfo!.SignatureMethod = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
        signedXml.SignedInfo.CanonicalizationMethod = "http://www.w3.org/2001/10/xml-exc-c14n#";

        signedXml.ComputeSignature();

        XmlElement signatureElement = signedXml.GetXml();

        // Insert Signature after the Issuer element per SAML spec.
        XmlNamespaceManager nsManager = new XmlNamespaceManager(doc.NameTable);
        nsManager.AddNamespace("saml", SamlAssertionNamespace);
        XmlNode? issuerNode = assertionElement.SelectSingleNode("saml:Issuer", nsManager);

        if (issuerNode?.NextSibling is not null)
        {
            assertionElement.InsertBefore(
                doc.ImportNode(signatureElement, deep: true), issuerNode.NextSibling);
        }
        else
        {
            assertionElement.AppendChild(doc.ImportNode(signatureElement, deep: true));
        }
    }

    /// <summary>
    /// Builds the SAML 2.0 Response envelope wrapping the signed Assertion.
    /// </summary>
    private XmlDocument BuildResponseEnvelope(
        string responseId,
        DateTimeOffset issueInstant,
        string destination,
        XmlElement signedAssertionElement)
    {
        var doc = new XmlDocument { PreserveWhitespace = true };

        XmlElement response = doc.CreateElement("samlp", "Response", SamlProtocolNamespace);
        response.SetAttribute("xmlns:samlp", SamlProtocolNamespace);
        response.SetAttribute("xmlns:saml", SamlAssertionNamespace);
        response.SetAttribute("ID", responseId);
        response.SetAttribute("Version", "2.0");
        response.SetAttribute("IssueInstant", issueInstant.UtcDateTime.ToString("o"));
        response.SetAttribute("Destination", destination);
        doc.AppendChild(response);

        // Issuer
        XmlElement issuer = doc.CreateElement("saml", "Issuer", SamlAssertionNamespace);
        issuer.InnerText = _issuerEntityId;
        response.AppendChild(issuer);

        // Status
        XmlElement status = doc.CreateElement("samlp", "Status", SamlProtocolNamespace);
        XmlElement statusCode = doc.CreateElement("samlp", "StatusCode", SamlProtocolNamespace);
        statusCode.SetAttribute("Value", SamlStatusSuccess);
        status.AppendChild(statusCode);
        response.AppendChild(status);

        // Import and append the signed assertion.
        XmlNode importedAssertion = doc.ImportNode(signedAssertionElement, deep: true);
        response.AppendChild(importedAssertion);

        return doc;
    }

    /// <summary>
    /// Maps the <see cref="SamlNameIdFormat"/> enum to the corresponding SAML URN string.
    /// </summary>
    private static string MapNameIdFormat(SamlNameIdFormat format)
    {
        return format switch
        {
            SamlNameIdFormat.EmailAddress => "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
            SamlNameIdFormat.Persistent => "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            SamlNameIdFormat.Transient => "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            SamlNameIdFormat.X509SubjectName => "urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName",
            SamlNameIdFormat.WindowsDomainQualifiedName => "urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName",
            SamlNameIdFormat.KerberosPrincipal => "urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos",
            SamlNameIdFormat.Entity => "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
            SamlNameIdFormat.Unspecified or _ => "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
        };
    }
}
