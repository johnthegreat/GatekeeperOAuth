using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Implements WS-Federation Passive Requestor Profile with SAML 1.1 token issuance.
/// </summary>
public sealed class WsFederationService : IWsFederationService
{
    private const string WsFedNs = "http://schemas.xmlsoap.org/ws/2005/02/trust";
    private const string WsPolicyNs = "http://schemas.xmlsoap.org/ws/2004/09/policy";
    private const string FedMetadataNs = "urn:oasis:names:tc:SAML:2.0:metadata";
    private const string Saml11Ns = "urn:oasis:names:tc:SAML:1.0:assertion";
    private const string WsAddressNs = "http://www.w3.org/2005/08/addressing";

    private readonly GatekeeperDbContext _db;
    private readonly IKeyManager _keyManager;
    private readonly IKeyEncryptionService _keyEncryption;
    private readonly IEventPublisher _events;
    private readonly string _issuer;
    private readonly ILogger<WsFederationService> _logger;

    public WsFederationService(
        GatekeeperDbContext db,
        IKeyManager keyManager,
        IKeyEncryptionService keyEncryption,
        IEventPublisher events,
        string issuer,
        ILogger<WsFederationService> logger)
    {
        _db = db;
        _keyManager = keyManager;
        _keyEncryption = keyEncryption;
        _events = events;
        _issuer = issuer;
        _logger = logger;
    }

    public async Task<WsFederationSignInResult> ProcessSignInAsync(
        Guid tenantId, Guid userId, string wtrealm, string wreply, string? wctx, CancellationToken ct)
    {
        User? user = await _db.Users
            .Where(u => u.Id == userId && u.TenantId == tenantId)
            .FirstOrDefaultAsync(ct);

        if (user is null)
        {
            return new WsFederationSignInResult(false, null, wreply, wctx, "User not found");
        }

        // Build SAML 1.1 assertion
        string saml11Token = await BuildSaml11TokenAsync(tenantId, user, wtrealm, ct);

        // Wrap in WS-Federation RequestSecurityTokenResponse (RSTR)
        string wresult = BuildWResult(saml11Token, wtrealm);

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.WsFederationSignInCompleted, tenantId,
            ActorType.User, userId.ToString(), "WsFederation", wtrealm,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["wtrealm"] = wtrealm,
                ["wreply"] = wreply
            }), ct);

        _logger.LogInformation("WS-Federation sign-in completed for user {UserId} to realm {Realm}", userId, wtrealm);
        return new WsFederationSignInResult(true, wresult, wreply, wctx, null);
    }

    public async Task ProcessSignOutAsync(Guid tenantId, Guid userId, string? wreply, CancellationToken ct)
    {
        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.WsFederationSignOutInitiated, tenantId,
            ActorType.User, userId.ToString(), "WsFederation", null,
            DateTimeOffset.UtcNow, null, null), ct);

        _logger.LogInformation("WS-Federation sign-out initiated for user {UserId}", userId);
    }

    public async Task<string> GenerateMetadataAsync(string issuer, CancellationToken ct)
    {
        SigningKey? signingKey = await _keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.RS256, ct);
        string? publicKeyXml = null;

        if (signingKey is not null)
        {
            byte[] keyBytes = _keyEncryption.Decrypt(signingKey.EncryptedPrivateKey);
            using RSA rsa = RSA.Create();
            rsa.ImportRSAPrivateKey(keyBytes, out _);
            publicKeyXml = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        }

        var sb = new StringBuilder();
        using (var writer = XmlWriter.Create(sb, new XmlWriterSettings { Indent = true, OmitXmlDeclaration = false, Encoding = Encoding.UTF8 }))
        {
            writer.WriteStartElement("EntityDescriptor", FedMetadataNs);
            writer.WriteAttributeString("entityID", issuer);

            // SecurityTokenService role descriptor
            writer.WriteStartElement("RoleDescriptor");
            writer.WriteAttributeString("xmlns", "fed", null, "http://docs.oasis-open.org/wsfed/federation/200706");
            writer.WriteAttributeString("xsi", "type", "http://www.w3.org/2001/XMLSchema-instance", "fed:SecurityTokenServiceType");
            writer.WriteAttributeString("protocolSupportEnumeration", "http://docs.oasis-open.org/wsfed/federation/200706");

            // Token types offered
            writer.WriteStartElement("fed", "TokenTypesOffered", "http://docs.oasis-open.org/wsfed/federation/200706");
            writer.WriteStartElement("fed", "TokenType", "http://docs.oasis-open.org/wsfed/federation/200706");
            writer.WriteAttributeString("Uri", "urn:oasis:names:tc:SAML:1.0:assertion");
            writer.WriteEndElement(); // TokenType
            writer.WriteStartElement("fed", "TokenType", "http://docs.oasis-open.org/wsfed/federation/200706");
            writer.WriteAttributeString("Uri", "urn:oasis:names:tc:SAML:2.0:assertion");
            writer.WriteEndElement(); // TokenType
            writer.WriteEndElement(); // TokenTypesOffered

            // Passive requestor endpoint
            writer.WriteStartElement("fed", "PassiveRequestorEndpoint", "http://docs.oasis-open.org/wsfed/federation/200706");
            writer.WriteStartElement("EndpointReference", WsAddressNs);
            writer.WriteElementString("Address", WsAddressNs, $"{issuer}/wsfed");
            writer.WriteEndElement(); // EndpointReference
            writer.WriteEndElement(); // PassiveRequestorEndpoint

            // Key descriptor for signing
            if (publicKeyXml is not null)
            {
                writer.WriteStartElement("KeyDescriptor", FedMetadataNs);
                writer.WriteAttributeString("use", "signing");
                writer.WriteStartElement("KeyInfo", "http://www.w3.org/2000/09/xmldsig#");
                writer.WriteStartElement("X509Data", "http://www.w3.org/2000/09/xmldsig#");
                writer.WriteElementString("X509Certificate", "http://www.w3.org/2000/09/xmldsig#", publicKeyXml);
                writer.WriteEndElement(); // X509Data
                writer.WriteEndElement(); // KeyInfo
                writer.WriteEndElement(); // KeyDescriptor
            }

            writer.WriteEndElement(); // RoleDescriptor
            writer.WriteEndElement(); // EntityDescriptor
        }

        return sb.ToString();
    }

    private async Task<string> BuildSaml11TokenAsync(Guid tenantId, User user, string audience, CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        DateTimeOffset notOnOrAfter = now.AddHours(1);
        string assertionId = $"_{Guid.NewGuid():N}";

        var doc = new XmlDocument();
        XmlElement assertion = doc.CreateElement("saml", "Assertion", Saml11Ns);
        assertion.SetAttribute("MajorVersion", "1");
        assertion.SetAttribute("MinorVersion", "1");
        assertion.SetAttribute("AssertionID", assertionId);
        assertion.SetAttribute("Issuer", _issuer);
        assertion.SetAttribute("IssueInstant", now.UtcDateTime.ToString("o"));
        doc.AppendChild(assertion);

        // Conditions
        XmlElement conditions = doc.CreateElement("saml", "Conditions", Saml11Ns);
        conditions.SetAttribute("NotBefore", now.UtcDateTime.ToString("o"));
        conditions.SetAttribute("NotOnOrAfter", notOnOrAfter.UtcDateTime.ToString("o"));

        XmlElement audienceRestriction = doc.CreateElement("saml", "AudienceRestrictionCondition", Saml11Ns);
        XmlElement audienceElem = doc.CreateElement("saml", "Audience", Saml11Ns);
        audienceElem.InnerText = audience;
        audienceRestriction.AppendChild(audienceElem);
        conditions.AppendChild(audienceRestriction);
        assertion.AppendChild(conditions);

        // Authentication statement
        XmlElement authnStatement = doc.CreateElement("saml", "AuthenticationStatement", Saml11Ns);
        authnStatement.SetAttribute("AuthenticationMethod", "urn:oasis:names:tc:SAML:1.0:am:password");
        authnStatement.SetAttribute("AuthenticationInstant", now.UtcDateTime.ToString("o"));

        XmlElement subject = doc.CreateElement("saml", "Subject", Saml11Ns);
        XmlElement nameId = doc.CreateElement("saml", "NameIdentifier", Saml11Ns);
        nameId.SetAttribute("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");
        nameId.InnerText = user.Email ?? user.Username;
        subject.AppendChild(nameId);

        XmlElement subjectConfirmation = doc.CreateElement("saml", "SubjectConfirmation", Saml11Ns);
        XmlElement confirmationMethod = doc.CreateElement("saml", "ConfirmationMethod", Saml11Ns);
        confirmationMethod.InnerText = "urn:oasis:names:tc:SAML:1.0:cm:bearer";
        subjectConfirmation.AppendChild(confirmationMethod);
        subject.AppendChild(subjectConfirmation);
        authnStatement.AppendChild(subject);
        assertion.AppendChild(authnStatement);

        // Attribute statement with user claims
        XmlElement attrStatement = doc.CreateElement("saml", "AttributeStatement", Saml11Ns);

        // Re-use the same subject
        XmlElement attrSubject = doc.CreateElement("saml", "Subject", Saml11Ns);
        XmlElement attrNameId = doc.CreateElement("saml", "NameIdentifier", Saml11Ns);
        attrNameId.SetAttribute("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");
        attrNameId.InnerText = user.Email ?? user.Username;
        attrSubject.AppendChild(attrNameId);
        attrStatement.AppendChild(attrSubject);

        AddAttribute(doc, attrStatement, "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", user.Username);
        if (!string.IsNullOrEmpty(user.Email))
            AddAttribute(doc, attrStatement, "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", user.Email);
        AddAttribute(doc, attrStatement, "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier", user.Id.ToString());

        assertion.AppendChild(attrStatement);

        // Sign the assertion
        await SignXmlElementAsync(doc, assertion, assertionId, ct);

        return doc.OuterXml;
    }

    private async Task SignXmlElementAsync(XmlDocument doc, XmlElement element, string referenceId, CancellationToken ct)
    {
        SigningKey? signingKey = await _keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.RS256, ct);
        if (signingKey is null) return;

        byte[] keyBytes = _keyEncryption.Decrypt(signingKey.EncryptedPrivateKey);
        using RSA rsa = RSA.Create();
        rsa.ImportRSAPrivateKey(keyBytes, out _);

        var signedXml = new SignedXml(doc) { SigningKey = rsa };

        var reference = new Reference($"#{referenceId}");
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signedXml.AddReference(reference);

        signedXml.ComputeSignature();
        XmlElement signatureElement = signedXml.GetXml();
        element.AppendChild(doc.ImportNode(signatureElement, true));
    }

    private static string BuildWResult(string samlToken, string appliesTo)
    {
        var sb = new StringBuilder();
        using var writer = XmlWriter.Create(sb, new XmlWriterSettings { Indent = false, OmitXmlDeclaration = true });

        writer.WriteStartElement("t", "RequestSecurityTokenResponse", WsFedNs);

        writer.WriteStartElement("t", "Lifetime", WsFedNs);
        writer.WriteStartElement("wsu", "Created", "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd");
        writer.WriteString(DateTimeOffset.UtcNow.UtcDateTime.ToString("o"));
        writer.WriteEndElement();
        writer.WriteStartElement("wsu", "Expires", "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd");
        writer.WriteString(DateTimeOffset.UtcNow.AddHours(1).UtcDateTime.ToString("o"));
        writer.WriteEndElement();
        writer.WriteEndElement(); // Lifetime

        writer.WriteStartElement("t", "AppliesTo", WsFedNs);
        writer.WriteStartElement("EndpointReference", WsAddressNs);
        writer.WriteElementString("Address", WsAddressNs, appliesTo);
        writer.WriteEndElement();
        writer.WriteEndElement(); // AppliesTo

        writer.WriteStartElement("t", "RequestedSecurityToken", WsFedNs);
        writer.WriteRaw(samlToken);
        writer.WriteEndElement();

        writer.WriteElementString("t", "TokenType", WsFedNs, "urn:oasis:names:tc:SAML:1.0:assertion");
        writer.WriteElementString("t", "RequestType", WsFedNs, "http://schemas.xmlsoap.org/ws/2005/02/trust/Issue");

        writer.WriteEndElement(); // RequestSecurityTokenResponse

        return sb.ToString();
    }

    private static void AddAttribute(XmlDocument doc, XmlElement parent, string name, string value)
    {
        XmlElement attr = doc.CreateElement("saml", "Attribute", Saml11Ns);
        attr.SetAttribute("AttributeName", name.Contains('/') ? name[(name.LastIndexOf('/') + 1)..] : name);
        attr.SetAttribute("AttributeNamespace", name.Contains('/') ? name[..name.LastIndexOf('/')] : "");

        XmlElement attrValue = doc.CreateElement("saml", "AttributeValue", Saml11Ns);
        attrValue.InnerText = value;
        attr.AppendChild(attrValue);
        parent.AppendChild(attr);
    }
}
