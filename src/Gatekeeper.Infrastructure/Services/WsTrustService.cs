using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Implements WS-Trust Security Token Service (STS) supporting Issue, Validate,
/// Renew, and Cancel operations with SAML 1.1 and 2.0 token types.
/// </summary>
public sealed class WsTrustService : IWsTrustService
{
    private const string WsTrust13Ns = "http://docs.oasis-open.org/ws-sx/ws-trust/200512";
    private const string WsTrust2005Ns = "http://schemas.xmlsoap.org/ws/2005/02/trust";
    private const string SoapEnvNs = "http://www.w3.org/2003/05/soap-envelope";
    private const string Soap11EnvNs = "http://schemas.xmlsoap.org/soap/envelope/";
    private const string WsAddressNs = "http://www.w3.org/2005/08/addressing";
    private const string Saml11Ns = "urn:oasis:names:tc:SAML:1.0:assertion";
    private const string Saml20Ns = "urn:oasis:names:tc:SAML:2.0:assertion";

    private const string IssueAction = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue";
    private const string ValidateAction = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Validate";
    private const string CancelAction = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Cancel";
    private const string RenewAction = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Renew";

    private readonly GatekeeperDbContext _db;
    private readonly IKeyManager _keyManager;
    private readonly IKeyEncryptionService _keyEncryption;
    private readonly IEventPublisher _events;
    private readonly string _issuer;
    private readonly ILogger<WsTrustService> _logger;

    public WsTrustService(
        GatekeeperDbContext db,
        IKeyManager keyManager,
        IKeyEncryptionService keyEncryption,
        IEventPublisher events,
        string issuer,
        ILogger<WsTrustService> logger)
    {
        _db = db;
        _keyManager = keyManager;
        _keyEncryption = keyEncryption;
        _events = events;
        _issuer = issuer;
        _logger = logger;
    }

    public async Task<WsTrustResponse> ProcessRequestAsync(Guid tenantId, string soapEnvelope, CancellationToken ct)
    {
        try
        {
            XDocument doc = XDocument.Parse(soapEnvelope);
            XNamespace soapNs = doc.Root?.Name.Namespace == XNamespace.Get(SoapEnvNs)
                ? XNamespace.Get(SoapEnvNs)
                : XNamespace.Get(Soap11EnvNs);

            XElement? body = doc.Root?.Element(soapNs + "Body");
            if (body is null)
            {
                return new WsTrustResponse(false, null, null, null, null, null, "Missing SOAP Body");
            }

            // Try WS-Trust 1.3 first, then 2005/02
            XNamespace trustNs = XNamespace.Get(WsTrust13Ns);
            XElement? rst = body.Element(trustNs + "RequestSecurityToken");
            if (rst is null)
            {
                trustNs = XNamespace.Get(WsTrust2005Ns);
                rst = body.Element(trustNs + "RequestSecurityToken");
            }

            if (rst is null)
            {
                return new WsTrustResponse(false, null, null, null, null, null, "Missing RequestSecurityToken element");
            }

            string? requestType = rst.Element(trustNs + "RequestType")?.Value;
            string? tokenType = rst.Element(trustNs + "TokenType")?.Value;
            string? keyType = rst.Element(trustNs + "KeyType")?.Value;
            string? appliesTo = rst.Element(trustNs + "AppliesTo")
                ?.Element(XNamespace.Get(WsAddressNs) + "EndpointReference")
                ?.Element(XNamespace.Get(WsAddressNs) + "Address")?.Value;

            string? onBehalfOf = rst.Element(trustNs + "OnBehalfOf")?.ToString();
            string? actAs = rst.Element(trustNs + "ActAs")?.ToString();

            WsTrustRequest request = new(
                requestType ?? IssueAction,
                appliesTo,
                tokenType,
                keyType,
                onBehalfOf,
                actAs);

            // Route based on request type
            if (requestType?.EndsWith("/Issue") == true || requestType is null)
            {
                // For Issue, we need a user context — check SOAP header for security token
                // In a real implementation, this would extract the user from the SOAP security header
                return await IssueTokenAsync(tenantId, Guid.Empty, request, ct);
            }

            if (requestType.EndsWith("/Validate"))
            {
                string? tokenXml = rst.Element(trustNs + "ValidateTarget")?.Elements().FirstOrDefault()?.ToString();
                return await ValidateTokenAsync(tenantId, tokenXml ?? "", tokenType ?? Saml20Ns, ct);
            }

            if (requestType.EndsWith("/Cancel"))
            {
                string? tokenXml = rst.Element(trustNs + "CancelTarget")?.Elements().FirstOrDefault()?.ToString();
                return await CancelTokenAsync(tenantId, tokenXml ?? "", ct);
            }

            if (requestType.EndsWith("/Renew"))
            {
                string? tokenXml = rst.Element(trustNs + "RenewTarget")?.Elements().FirstOrDefault()?.ToString();
                return await RenewTokenAsync(tenantId, Guid.Empty, tokenXml ?? "", tokenType ?? Saml20Ns, ct);
            }

            return new WsTrustResponse(false, null, null, null, null, null, $"Unsupported request type: {requestType}");
        }
        catch (XmlException ex)
        {
            return new WsTrustResponse(false, null, null, null, null, null, $"Invalid SOAP XML: {ex.Message}");
        }
    }

    public async Task<WsTrustResponse> IssueTokenAsync(Guid tenantId, Guid userId, WsTrustRequest request, CancellationToken ct)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        DateTimeOffset expires = now.AddHours(1);

        string tokenType = request.TokenType ?? Saml20Ns;
        bool isSaml11 = tokenType.Contains("SAML:1.0") || tokenType.Contains("saml:1.0");

        User? user = userId != Guid.Empty
            ? await _db.Users.Where(u => u.Id == userId && u.TenantId == tenantId).FirstOrDefaultAsync(ct)
            : null;

        string tokenXml;
        if (isSaml11)
        {
            tokenXml = BuildSaml11Assertion(user, request.AppliesTo ?? _issuer, now, expires);
        }
        else
        {
            tokenXml = BuildSaml20Assertion(user, request.AppliesTo ?? _issuer, now, expires);
        }

        // Sign the token
        tokenXml = await SignTokenAsync(tokenXml, ct);

        string rstr = WrapInRstr(tokenXml, tokenType, now, expires, request.AppliesTo);

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.WsTrustTokenIssued, tenantId,
            ActorType.System, userId != Guid.Empty ? userId.ToString() : null,
            "WsTrust", request.AppliesTo,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["tokenType"] = tokenType,
                ["appliesTo"] = request.AppliesTo ?? ""
            }), ct);

        _logger.LogInformation("WS-Trust token issued (type: {TokenType}) for appliesTo {AppliesTo}", tokenType, request.AppliesTo);
        return new WsTrustResponse(true, rstr, tokenXml, tokenType, now, expires, null);
    }

    public async Task<WsTrustResponse> ValidateTokenAsync(Guid tenantId, string tokenXml, string tokenType, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(tokenXml))
        {
            return new WsTrustResponse(false, null, null, null, null, null, "No token provided for validation");
        }

        // Parse and verify signature
        bool isValid = VerifyTokenSignature(tokenXml);

        // Check expiration
        bool isExpired = IsTokenExpired(tokenXml);

        if (!isValid || isExpired)
        {
            return new WsTrustResponse(false, null, null, tokenType, null, null,
                !isValid ? "Token signature is invalid" : "Token is expired");
        }

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.WsTrustTokenValidated, tenantId,
            ActorType.System, null, "WsTrust", null,
            DateTimeOffset.UtcNow, null, null), ct);

        string statusResponse = BuildValidationResponse(tokenXml, tokenType, true);
        return new WsTrustResponse(true, statusResponse, tokenXml, tokenType, null, null, null);
    }

    public async Task<WsTrustResponse> CancelTokenAsync(Guid tenantId, string tokenXml, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(tokenXml))
        {
            return new WsTrustResponse(false, null, null, null, null, null, "No token provided for cancellation");
        }

        // In a stateful implementation, this would add the token to a revocation list.
        // For now, we acknowledge the cancellation.
        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.WsTrustTokenCancelled, tenantId,
            ActorType.System, null, "WsTrust", null,
            DateTimeOffset.UtcNow, null, null), ct);

        _logger.LogInformation("WS-Trust token cancelled");

        string response = BuildCancelResponse();
        return new WsTrustResponse(true, response, null, null, null, null, null);
    }

    public async Task<WsTrustResponse> RenewTokenAsync(Guid tenantId, Guid userId, string tokenXml, string tokenType, CancellationToken ct)
    {
        // Validate the old token first
        WsTrustResponse validationResult = await ValidateTokenAsync(tenantId, tokenXml, tokenType, ct);

        // Issue a new token even if the old one is expired (renew use case)
        WsTrustRequest issueRequest = new(RenewAction, null, tokenType, null, null, null);
        WsTrustResponse newToken = await IssueTokenAsync(tenantId, userId, issueRequest, ct);

        if (newToken.Success)
        {
            await _events.PublishAsync(new DomainEvent(
                Guid.NewGuid(), EventType.WsTrustTokenRenewed, tenantId,
                ActorType.System, userId != Guid.Empty ? userId.ToString() : null,
                "WsTrust", null,
                DateTimeOffset.UtcNow, null, null), ct);
        }

        return newToken;
    }

    private string BuildSaml11Assertion(User? user, string audience, DateTimeOffset notBefore, DateTimeOffset notOnOrAfter)
    {
        string id = $"_{Guid.NewGuid():N}";
        string nameId = user?.Email ?? user?.Username ?? "anonymous";

        var sb = new StringBuilder();
        using var writer = XmlWriter.Create(sb, new XmlWriterSettings { OmitXmlDeclaration = true });

        writer.WriteStartElement("saml", "Assertion", Saml11Ns);
        writer.WriteAttributeString("MajorVersion", "1");
        writer.WriteAttributeString("MinorVersion", "1");
        writer.WriteAttributeString("AssertionID", id);
        writer.WriteAttributeString("Issuer", _issuer);
        writer.WriteAttributeString("IssueInstant", notBefore.UtcDateTime.ToString("o"));

        // Conditions
        writer.WriteStartElement("saml", "Conditions", Saml11Ns);
        writer.WriteAttributeString("NotBefore", notBefore.UtcDateTime.ToString("o"));
        writer.WriteAttributeString("NotOnOrAfter", notOnOrAfter.UtcDateTime.ToString("o"));
        writer.WriteStartElement("saml", "AudienceRestrictionCondition", Saml11Ns);
        writer.WriteElementString("saml", "Audience", Saml11Ns, audience);
        writer.WriteEndElement();
        writer.WriteEndElement();

        // AuthenticationStatement
        writer.WriteStartElement("saml", "AuthenticationStatement", Saml11Ns);
        writer.WriteAttributeString("AuthenticationMethod", "urn:oasis:names:tc:SAML:1.0:am:password");
        writer.WriteAttributeString("AuthenticationInstant", notBefore.UtcDateTime.ToString("o"));
        writer.WriteStartElement("saml", "Subject", Saml11Ns);
        writer.WriteStartElement("saml", "NameIdentifier", Saml11Ns);
        writer.WriteString(nameId);
        writer.WriteEndElement();
        writer.WriteStartElement("saml", "SubjectConfirmation", Saml11Ns);
        writer.WriteElementString("saml", "ConfirmationMethod", Saml11Ns, "urn:oasis:names:tc:SAML:1.0:cm:bearer");
        writer.WriteEndElement();
        writer.WriteEndElement(); // Subject
        writer.WriteEndElement(); // AuthenticationStatement

        writer.WriteEndElement(); // Assertion

        return sb.ToString();
    }

    private string BuildSaml20Assertion(User? user, string audience, DateTimeOffset notBefore, DateTimeOffset notOnOrAfter)
    {
        string id = $"_{Guid.NewGuid():N}";
        string nameId = user?.Email ?? user?.Username ?? "anonymous";

        var sb = new StringBuilder();
        using var writer = XmlWriter.Create(sb, new XmlWriterSettings { OmitXmlDeclaration = true });

        writer.WriteStartElement("saml2", "Assertion", Saml20Ns);
        writer.WriteAttributeString("ID", id);
        writer.WriteAttributeString("Version", "2.0");
        writer.WriteAttributeString("IssueInstant", notBefore.UtcDateTime.ToString("o"));

        writer.WriteElementString("saml2", "Issuer", Saml20Ns, _issuer);

        // Conditions
        writer.WriteStartElement("saml2", "Conditions", Saml20Ns);
        writer.WriteAttributeString("NotBefore", notBefore.UtcDateTime.ToString("o"));
        writer.WriteAttributeString("NotOnOrAfter", notOnOrAfter.UtcDateTime.ToString("o"));
        writer.WriteStartElement("saml2", "AudienceRestriction", Saml20Ns);
        writer.WriteElementString("saml2", "Audience", Saml20Ns, audience);
        writer.WriteEndElement();
        writer.WriteEndElement();

        // AuthnStatement
        writer.WriteStartElement("saml2", "AuthnStatement", Saml20Ns);
        writer.WriteAttributeString("AuthnInstant", notBefore.UtcDateTime.ToString("o"));
        writer.WriteStartElement("saml2", "AuthnContext", Saml20Ns);
        writer.WriteElementString("saml2", "AuthnContextClassRef", Saml20Ns,
            "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport");
        writer.WriteEndElement();
        writer.WriteEndElement();

        // Subject
        writer.WriteStartElement("saml2", "Subject", Saml20Ns);
        writer.WriteStartElement("saml2", "NameID", Saml20Ns);
        writer.WriteAttributeString("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");
        writer.WriteString(nameId);
        writer.WriteEndElement();
        writer.WriteStartElement("saml2", "SubjectConfirmation", Saml20Ns);
        writer.WriteAttributeString("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer");
        writer.WriteStartElement("saml2", "SubjectConfirmationData", Saml20Ns);
        writer.WriteAttributeString("Recipient", audience);
        writer.WriteAttributeString("NotOnOrAfter", notOnOrAfter.UtcDateTime.ToString("o"));
        writer.WriteEndElement();
        writer.WriteEndElement();
        writer.WriteEndElement(); // Subject

        writer.WriteEndElement(); // Assertion

        return sb.ToString();
    }

    private async Task<string> SignTokenAsync(string tokenXml, CancellationToken ct)
    {
        SigningKey? signingKey = await _keyManager.GetActiveSigningKeyAsync(SigningAlgorithm.RS256, ct);
        if (signingKey is null) return tokenXml;

        byte[] keyBytes = _keyEncryption.Decrypt(signingKey.EncryptedPrivateKey);
        using RSA rsa = RSA.Create();
        rsa.ImportRSAPrivateKey(keyBytes, out _);

        var doc = new XmlDocument();
        doc.LoadXml(tokenXml);

        // Find the assertion element and its ID attribute
        XmlElement? assertionElement = doc.DocumentElement;
        if (assertionElement is null) return tokenXml;

        string? idAttr = assertionElement.GetAttribute("ID");
        if (string.IsNullOrEmpty(idAttr))
            idAttr = assertionElement.GetAttribute("AssertionID");

        if (string.IsNullOrEmpty(idAttr)) return tokenXml;

        var signedXml = new SignedXml(doc) { SigningKey = rsa };
        var reference = new Reference($"#{idAttr}");
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signedXml.AddReference(reference);
        signedXml.ComputeSignature();

        XmlElement sig = signedXml.GetXml();
        assertionElement.AppendChild(doc.ImportNode(sig, true));

        return doc.OuterXml;
    }

    private static bool VerifyTokenSignature(string tokenXml)
    {
        try
        {
            var doc = new XmlDocument();
            doc.LoadXml(tokenXml);

            var signedXml = new SignedXml(doc);
            XmlNodeList? signatureNodes = doc.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#");

            if (signatureNodes.Count == 0)
                return false;

            signedXml.LoadXml((XmlElement)signatureNodes[0]!);
            return signedXml.CheckSignature();
        }
        catch
        {
            return false;
        }
    }

    private static bool IsTokenExpired(string tokenXml)
    {
        try
        {
            XDocument doc = XDocument.Parse(tokenXml);
            // Check SAML 2.0 Conditions
            XElement? conditions = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Conditions");
            string? notOnOrAfter = conditions?.Attribute("NotOnOrAfter")?.Value;

            if (notOnOrAfter is not null && DateTimeOffset.TryParse(notOnOrAfter, out DateTimeOffset expiry))
            {
                return DateTimeOffset.UtcNow >= expiry;
            }

            return false;
        }
        catch
        {
            return true;
        }
    }

    private static string WrapInRstr(string tokenXml, string tokenType, DateTimeOffset created, DateTimeOffset expires, string? appliesTo)
    {
        var sb = new StringBuilder();
        using var writer = XmlWriter.Create(sb, new XmlWriterSettings { OmitXmlDeclaration = true });

        writer.WriteStartElement("trust", "RequestSecurityTokenResponse", WsTrust13Ns);

        writer.WriteElementString("trust", "TokenType", WsTrust13Ns, tokenType);

        writer.WriteStartElement("trust", "Lifetime", WsTrust13Ns);
        writer.WriteStartElement("wsu", "Created", "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd");
        writer.WriteString(created.UtcDateTime.ToString("o"));
        writer.WriteEndElement();
        writer.WriteStartElement("wsu", "Expires", "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd");
        writer.WriteString(expires.UtcDateTime.ToString("o"));
        writer.WriteEndElement();
        writer.WriteEndElement();

        if (!string.IsNullOrEmpty(appliesTo))
        {
            writer.WriteStartElement("trust", "AppliesTo", WsTrust13Ns);
            writer.WriteStartElement("EndpointReference", WsAddressNs);
            writer.WriteElementString("Address", WsAddressNs, appliesTo);
            writer.WriteEndElement();
            writer.WriteEndElement();
        }

        writer.WriteStartElement("trust", "RequestedSecurityToken", WsTrust13Ns);
        writer.WriteRaw(tokenXml);
        writer.WriteEndElement();

        writer.WriteElementString("trust", "RequestType", WsTrust13Ns, IssueAction);

        writer.WriteEndElement();

        return sb.ToString();
    }

    private static string BuildValidationResponse(string tokenXml, string tokenType, bool isValid)
    {
        var sb = new StringBuilder();
        using var writer = XmlWriter.Create(sb, new XmlWriterSettings { OmitXmlDeclaration = true });

        writer.WriteStartElement("trust", "RequestSecurityTokenResponse", WsTrust13Ns);
        writer.WriteElementString("trust", "TokenType", WsTrust13Ns, tokenType);

        writer.WriteStartElement("trust", "Status", WsTrust13Ns);
        writer.WriteElementString("trust", "Code", WsTrust13Ns,
            isValid ? "http://docs.oasis-open.org/ws-sx/ws-trust/200512/status/valid"
                    : "http://docs.oasis-open.org/ws-sx/ws-trust/200512/status/invalid");
        writer.WriteEndElement();

        writer.WriteEndElement();
        return sb.ToString();
    }

    private static string BuildCancelResponse()
    {
        var sb = new StringBuilder();
        using var writer = XmlWriter.Create(sb, new XmlWriterSettings { OmitXmlDeclaration = true });

        writer.WriteStartElement("trust", "RequestSecurityTokenResponse", WsTrust13Ns);
        writer.WriteStartElement("trust", "RequestedTokenCancelled", WsTrust13Ns);
        writer.WriteEndElement();
        writer.WriteEndElement();

        return sb.ToString();
    }
}
