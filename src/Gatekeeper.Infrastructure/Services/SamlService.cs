using System.IO.Compression;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Orchestrates SAML 2.0 authentication flows including AuthnRequest generation,
/// response processing, and single logout for both SP-initiated and IdP-initiated scenarios.
/// </summary>
public sealed class SamlService : ISamlService
{
    private readonly GatekeeperDbContext _db;
    private readonly ISamlAssertionValidator _assertionValidator;
    private readonly ISamlAssertionBuilder _assertionBuilder;
    private readonly ISamlMetadataService _metadataService;
    private readonly IIdentityProviderService _idpService;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<SamlService> _logger;

    private const string Saml2pNamespace = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string Saml2Namespace = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string SuccessStatus = "urn:oasis:names:tc:SAML:2.0:status:Success";

    public SamlService(
        GatekeeperDbContext db,
        ISamlAssertionValidator assertionValidator,
        ISamlAssertionBuilder assertionBuilder,
        ISamlMetadataService metadataService,
        IIdentityProviderService idpService,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<SamlService> logger)
    {
        _db = db;
        _assertionValidator = assertionValidator;
        _assertionBuilder = assertionBuilder;
        _metadataService = metadataService;
        _idpService = idpService;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<string> GenerateAuthnRequestAsync(
        Guid identityProviderId, string? relayState, CancellationToken ct)
    {
        SamlIdentityProviderConfig config = await GetSamlIdpConfigAsync(identityProviderId, ct);

        string requestId = "_" + Guid.NewGuid().ToString("N");
        string issueInstant = DateTimeOffset.UtcNow.ToString("o");
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // Determine the ACS URL (our SP endpoint)
        SamlServiceProviderConfig? spConfig = await _db.SamlServiceProviderConfigs
            .FirstOrDefaultAsync(sp => sp.TenantId == tenantId && sp.IsActive, ct);

        string acsUrl = spConfig?.AssertionConsumerServiceUrl ?? string.Empty;
        string spEntityId = spConfig?.EntityId ?? string.Empty;

        var xml = new StringBuilder();
        xml.Append($"<samlp:AuthnRequest xmlns:samlp=\"{Saml2pNamespace}\" ");
        xml.Append($"xmlns:saml=\"{Saml2Namespace}\" ");
        xml.Append($"ID=\"{requestId}\" ");
        xml.Append($"Version=\"2.0\" ");
        xml.Append($"IssueInstant=\"{issueInstant}\" ");
        xml.Append($"Destination=\"{SecurityElement.Escape(config.SingleSignOnServiceUrl)}\" ");
        xml.Append($"AssertionConsumerServiceURL=\"{SecurityElement.Escape(acsUrl)}\" ");
        xml.Append($"ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\">");
        xml.Append($"<saml:Issuer>{SecurityElement.Escape(spEntityId)}</saml:Issuer>");
        xml.Append($"<samlp:NameIDPolicy Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\" AllowCreate=\"true\"/>");
        xml.Append("</samlp:AuthnRequest>");

        string authnRequestXml = xml.ToString();

        _logger.LogInformation("Generated SAML AuthnRequest {RequestId} for IdP {IdpId}",
            requestId, identityProviderId);

        await _eventPublisher.PublishAsync(new Core.Events.DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.SamlAuthnRequestReceived,
            TenantId: tenantId != Guid.Empty ? tenantId : null,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "SamlIdp",
            TargetId: identityProviderId.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["description"] = $"SAML AuthnRequest {requestId} generated for IdP {identityProviderId}"
            }
        ), ct);

        // Encode based on binding type
        if (config.SamlBinding == SamlBinding.HttpRedirect)
        {
            return DeflateAndBase64Encode(authnRequestXml);
        }

        // HTTP-POST: simple base64
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(authnRequestXml));
    }

    /// <inheritdoc />
    public async Task<SamlAssertionDto> ProcessResponseAsync(
        string samlResponse, string? relayState, CancellationToken ct)
    {
        // Decode the base64 SAML response
        byte[] responseBytes = Convert.FromBase64String(samlResponse);
        string responseXml = Encoding.UTF8.GetString(responseBytes);

        // Extract the Issuer from the response to find the matching IdP config
        string issuer = ExtractIssuerFromResponse(responseXml);

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        SamlIdentityProviderConfig? config = await _db.SamlIdentityProviderConfigs
            .FirstOrDefaultAsync(c => c.TenantId == tenantId && c.EntityId == issuer && c.IsActive, ct);

        if (config is null)
        {
            throw new InvalidOperationException(
                $"No active SAML IdP configuration found for issuer '{issuer}'.");
        }

        // Get our SP config for audience validation
        SamlServiceProviderConfig? spConfig = await _db.SamlServiceProviderConfigs
            .FirstOrDefaultAsync(sp => sp.TenantId == tenantId && sp.IsActive, ct);

        string expectedAudience = spConfig?.EntityId ?? string.Empty;
        string? expectedDestination = spConfig?.AssertionConsumerServiceUrl;

        var validationParameters = new SamlValidationParameters
        {
            ExpectedAudience = expectedAudience,
            ExpectedDestination = expectedDestination,
            TrustedSigningCertificates = [config.SigningCertificatePem],
            AllowedClockSkew = TimeSpan.FromMinutes(5),
            ValidateLifetime = true
        };

        SamlAssertionDto? assertion = await _assertionValidator.ValidateAsync(
            responseXml, validationParameters, ct);

        if (assertion is null)
        {
            throw new InvalidOperationException(
                "SAML response validation failed: authentication was unsuccessful.");
        }

        _logger.LogInformation(
            "Successfully processed SAML response from IdP {Issuer}, subject: {Subject}",
            issuer, assertion.Subject);

        await _eventPublisher.PublishAsync(new Core.Events.DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.SamlAssertionValidated,
            TenantId: tenantId != Guid.Empty ? tenantId : null,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "SamlAssertion",
            TargetId: assertion.Subject,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["description"] = $"SAML response processed for subject {assertion.Subject} from {issuer}"
            }
        ), ct);

        return assertion;
    }

    /// <inheritdoc />
    public async Task<string> GenerateLogoutRequestAsync(
        Guid identityProviderId, string nameId, string? sessionIndex, CancellationToken ct)
    {
        SamlIdentityProviderConfig config = await GetSamlIdpConfigAsync(identityProviderId, ct);

        if (string.IsNullOrEmpty(config.SingleLogoutServiceUrl))
        {
            throw new InvalidOperationException(
                $"SAML IdP {identityProviderId} does not have a Single Logout Service URL configured.");
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        SamlServiceProviderConfig? spConfig = await _db.SamlServiceProviderConfigs
            .FirstOrDefaultAsync(sp => sp.TenantId == tenantId && sp.IsActive, ct);

        string spEntityId = spConfig?.EntityId ?? string.Empty;
        string requestId = "_" + Guid.NewGuid().ToString("N");
        string issueInstant = DateTimeOffset.UtcNow.ToString("o");

        var xml = new StringBuilder();
        xml.Append($"<samlp:LogoutRequest xmlns:samlp=\"{Saml2pNamespace}\" ");
        xml.Append($"xmlns:saml=\"{Saml2Namespace}\" ");
        xml.Append($"ID=\"{requestId}\" ");
        xml.Append($"Version=\"2.0\" ");
        xml.Append($"IssueInstant=\"{issueInstant}\" ");
        xml.Append($"Destination=\"{SecurityElement.Escape(config.SingleLogoutServiceUrl)}\">");
        xml.Append($"<saml:Issuer>{SecurityElement.Escape(spEntityId)}</saml:Issuer>");
        xml.Append($"<saml:NameID Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">");
        xml.Append(SecurityElement.Escape(nameId));
        xml.Append("</saml:NameID>");

        if (!string.IsNullOrEmpty(sessionIndex))
        {
            xml.Append($"<samlp:SessionIndex>{SecurityElement.Escape(sessionIndex)}</samlp:SessionIndex>");
        }

        xml.Append("</samlp:LogoutRequest>");

        string logoutRequestXml = xml.ToString();

        _logger.LogInformation("Generated SAML LogoutRequest {RequestId} for IdP {IdpId}",
            requestId, identityProviderId);

        if (config.SamlBinding == SamlBinding.HttpRedirect)
        {
            return DeflateAndBase64Encode(logoutRequestXml);
        }

        return Convert.ToBase64String(Encoding.UTF8.GetBytes(logoutRequestXml));
    }

    /// <inheritdoc />
    public async Task ProcessLogoutResponseAsync(string samlResponse, CancellationToken ct)
    {
        byte[] responseBytes = Convert.FromBase64String(samlResponse);
        string responseXml = Encoding.UTF8.GetString(responseBytes);

        // Parse the status from the LogoutResponse
        var doc = new XmlDocument();
        doc.LoadXml(responseXml);

        var nsMgr = new XmlNamespaceManager(doc.NameTable);
        nsMgr.AddNamespace("samlp", Saml2pNamespace);
        nsMgr.AddNamespace("saml", Saml2Namespace);

        XmlNode? statusCodeNode = doc.SelectSingleNode(
            "//samlp:LogoutResponse/samlp:Status/samlp:StatusCode", nsMgr);

        string? statusCode = statusCodeNode?.Attributes?["Value"]?.Value;

        if (statusCode != SuccessStatus)
        {
            _logger.LogWarning("SAML LogoutResponse indicated failure: {StatusCode}", statusCode);
            throw new InvalidOperationException(
                $"SAML logout failed with status: {statusCode}");
        }

        _logger.LogInformation("Successfully processed SAML LogoutResponse");

        await _eventPublisher.PublishAsync(new Core.Events.DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.SamlSloCompleted,
            TenantId: null,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "SamlSlo",
            TargetId: null,
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["description"] = "SAML single logout completed successfully"
            }
        ), ct);
    }

    // ── Private Helpers ──────────────────────────────────────────────

    private async Task<SamlIdentityProviderConfig> GetSamlIdpConfigAsync(
        Guid identityProviderId, CancellationToken ct)
    {
        SamlIdentityProviderConfig? config = await _db.SamlIdentityProviderConfigs
            .FirstOrDefaultAsync(c => c.IdentityProviderId == identityProviderId && c.IsActive, ct);

        if (config is null)
        {
            throw new InvalidOperationException(
                $"No active SAML IdP configuration found for identity provider '{identityProviderId}'.");
        }

        return config;
    }

    private static string ExtractIssuerFromResponse(string responseXml)
    {
        var doc = new XmlDocument();
        doc.LoadXml(responseXml);

        var nsMgr = new XmlNamespaceManager(doc.NameTable);
        nsMgr.AddNamespace("saml", Saml2Namespace);
        nsMgr.AddNamespace("samlp", Saml2pNamespace);

        XmlNode? issuerNode = doc.SelectSingleNode("//samlp:Response/saml:Issuer", nsMgr);
        return issuerNode?.InnerText
            ?? throw new InvalidOperationException("SAML response does not contain an Issuer element.");
    }

    private static string DeflateAndBase64Encode(string xml)
    {
        byte[] xmlBytes = Encoding.UTF8.GetBytes(xml);

        using var output = new MemoryStream();
        using (var deflate = new DeflateStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(xmlBytes, 0, xmlBytes.Length);
        }

        return Convert.ToBase64String(output.ToArray());
    }
}
