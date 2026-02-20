using System.Security.Cryptography.X509Certificates;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Endpoint for Smart Card / PIV / CAC certificate-based authentication.
/// Extracts the TLS client certificate and delegates to the smart card auth service.
/// </summary>
[FeatureGate(FeatureGateKeys.AuthSmartCard)]
[ApiController]
[Route("api/v1/auth/smartcard")]
public sealed class SmartCardAuthController : ControllerBase
{
    private readonly ISmartCardAuthService _smartCardService;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<SmartCardAuthController> _logger;

    public SmartCardAuthController(
        ISmartCardAuthService smartCardService,
        ITenantProvider tenantProvider,
        ILogger<SmartCardAuthController> logger)
    {
        _smartCardService = smartCardService;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <summary>
    /// Authenticates using a client certificate presented via TLS mutual authentication.
    /// The certificate is validated for PIV OIDs, revocation status, and mapped to a user.
    /// </summary>
    [HttpPost("authenticate")]
    public async Task<IActionResult> Authenticate(CancellationToken ct)
    {
        X509Certificate2? clientCert = await HttpContext.Connection.GetClientCertificateAsync();

        if (clientCert is null)
        {
            return Unauthorized(new { error = "no_certificate", error_description = "No client certificate presented" });
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        SmartCardAuthResult result = await _smartCardService.AuthenticateAsync(tenantId, clientCert, ct);

        if (!result.Success)
        {
            return Unauthorized(new
            {
                error = "smart_card_auth_failed",
                error_description = result.Error,
                revocation_check_failed = result.RevocationCheckFailed
            });
        }

        return Ok(new
        {
            user_id = result.UserId,
            edipi = result.Edipi,
            common_name = result.CommonName,
            authenticated = true
        });
    }

    /// <summary>
    /// Returns information about the presented client certificate without full authentication.
    /// Useful for debugging certificate configuration.
    /// </summary>
    [HttpGet("cert-info")]
    public async Task<IActionResult> GetCertInfo()
    {
        X509Certificate2? clientCert = await HttpContext.Connection.GetClientCertificateAsync();

        if (clientCert is null)
        {
            return NotFound(new { error = "no_certificate", error_description = "No client certificate presented" });
        }

        return Ok(new
        {
            subject = clientCert.Subject,
            issuer = clientCert.Issuer,
            thumbprint = clientCert.Thumbprint,
            serial = clientCert.SerialNumber,
            not_before = clientCert.NotBefore,
            not_after = clientCert.NotAfter,
            edipi = _smartCardService.ExtractEdipi(clientCert),
            has_piv_oids = _smartCardService.ValidatePivOids(clientCert)
        });
    }
}
