using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Configuration;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin endpoints for managing trusted CA certificates, certificate pins,
/// and mTLS configuration. All endpoints require the admin API key.
/// </summary>
[ApiController]
[Route("api/v1/admin/certificates")]
public sealed class AdminCertificatesController : ControllerBase
{
    private readonly GatekeeperDbContext _db;
    private readonly ICertificatePinningService _pinningService;
    private readonly ITenantProvider _tenantProvider;
    private readonly IEventPublisher _eventPublisher;
    private readonly MtlsOptions _mtlsOptions;

    /// <summary>
    /// Initializes a new instance of <see cref="AdminCertificatesController"/>.
    /// </summary>
    public AdminCertificatesController(
        GatekeeperDbContext db,
        ICertificatePinningService pinningService,
        ITenantProvider tenantProvider,
        IEventPublisher eventPublisher,
        IOptions<MtlsOptions> mtlsOptions)
    {
        _db = db;
        _pinningService = pinningService;
        _tenantProvider = tenantProvider;
        _eventPublisher = eventPublisher;
        _mtlsOptions = mtlsOptions.Value;
    }

    // ── Trust Store CRUD ─────────────────────────────────────────────

    /// <summary>
    /// Lists all trusted certificates for the current tenant.
    /// </summary>
    [HttpGet("trust-store")]
    public async Task<IActionResult> ListTrustedCertificates(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        List<TrustedCertificate> certs = await _db.Set<TrustedCertificate>()
            .Where(c => c.TenantId == tenantId)
            .OrderByDescending(c => c.CreatedAt)
            .ToListAsync(ct);

        return Ok(certs.Select(MapTrustedCertResponse));
    }

    /// <summary>
    /// Gets a trusted certificate by ID.
    /// </summary>
    [HttpGet("trust-store/{id:guid}")]
    public async Task<IActionResult> GetTrustedCertificate(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        TrustedCertificate? cert = await _db.Set<TrustedCertificate>()
            .FirstOrDefaultAsync(c => c.Id == id && c.TenantId == tenantId, ct);

        if (cert is null)
            return NotFound(ProblemDetailsFor("Trusted certificate not found."));

        return Ok(MapTrustedCertResponse(cert));
    }

    /// <summary>
    /// Adds a trusted CA/leaf certificate to the trust store.
    /// </summary>
    [HttpPost("trust-store")]
    public async Task<IActionResult> AddTrustedCertificate(
        [FromBody] CreateTrustedCertificateRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.CertificatePem))
            return BadRequest(ProblemDetailsFor("certificate_pem is required."));

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var cert = new TrustedCertificate
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            SubjectDn = request.SubjectDn ?? string.Empty,
            IssuerDn = request.IssuerDn ?? string.Empty,
            Thumbprint = request.Thumbprint ?? string.Empty,
            CertificatePem = request.CertificatePem,
            IsActive = request.IsActive ?? true,
            ExpiresAt = request.ExpiresAt ?? DateTimeOffset.UtcNow.AddYears(10),
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.Set<TrustedCertificate>().Add(cert);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new Core.Events.DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.CertificateAuthAttempted,
            TenantId: tenantId != Guid.Empty ? tenantId : null,
            ActorType: ActorType.System,
            ActorId: null,
            TargetType: "TrustedCertificate",
            TargetId: cert.Id.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["description"] = $"Trusted certificate added: {cert.SubjectDn}"
            }
        ), ct);

        return CreatedAtAction(
            nameof(GetTrustedCertificate),
            new { id = cert.Id },
            MapTrustedCertResponse(cert));
    }

    /// <summary>
    /// Updates a trusted certificate's metadata (active status, etc.).
    /// </summary>
    [HttpPut("trust-store/{id:guid}")]
    public async Task<IActionResult> UpdateTrustedCertificate(
        Guid id, [FromBody] UpdateTrustedCertificateRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        TrustedCertificate? cert = await _db.Set<TrustedCertificate>()
            .FirstOrDefaultAsync(c => c.Id == id && c.TenantId == tenantId, ct);

        if (cert is null)
            return NotFound(ProblemDetailsFor("Trusted certificate not found."));

        if (request.SubjectDn is not null) cert.SubjectDn = request.SubjectDn;
        if (request.IssuerDn is not null) cert.IssuerDn = request.IssuerDn;
        if (request.Thumbprint is not null) cert.Thumbprint = request.Thumbprint;
        if (request.CertificatePem is not null) cert.CertificatePem = request.CertificatePem;
        if (request.IsActive.HasValue) cert.IsActive = request.IsActive.Value;
        if (request.ExpiresAt.HasValue) cert.ExpiresAt = request.ExpiresAt.Value;

        await _db.SaveChangesAsync(ct);

        return Ok(MapTrustedCertResponse(cert));
    }

    /// <summary>
    /// Removes a trusted certificate from the trust store.
    /// </summary>
    [HttpDelete("trust-store/{id:guid}")]
    public async Task<IActionResult> DeleteTrustedCertificate(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        TrustedCertificate? cert = await _db.Set<TrustedCertificate>()
            .FirstOrDefaultAsync(c => c.Id == id && c.TenantId == tenantId, ct);

        if (cert is null)
            return NotFound(ProblemDetailsFor("Trusted certificate not found."));

        _db.Set<TrustedCertificate>().Remove(cert);
        await _db.SaveChangesAsync(ct);

        return NoContent();
    }

    // ── mTLS Configuration ───────────────────────────────────────────

    /// <summary>
    /// Gets the current mTLS enforcement configuration.
    /// </summary>
    [HttpGet("config")]
    public IActionResult GetMtlsConfig()
    {
        return Ok(new
        {
            enforcement_mode = _mtlsOptions.EnforcementMode.ToString(),
            required_paths = _mtlsOptions.RequiredPaths,
            validate_chain = _mtlsOptions.ValidateChain
        });
    }

    /// <summary>
    /// Updates mTLS enforcement configuration.
    /// Note: This updates the in-memory options for the current process only.
    /// Persistent config changes require environment variable updates.
    /// </summary>
    [HttpPut("config")]
    public IActionResult UpdateMtlsConfig([FromBody] UpdateMtlsConfigRequest request)
    {
        if (request.EnforcementMode is not null &&
            Enum.TryParse<CertificateAuthMethod>(request.EnforcementMode, true, out CertificateAuthMethod mode))
        {
            _mtlsOptions.EnforcementMode = mode;
        }

        if (request.RequiredPaths is not null)
            _mtlsOptions.RequiredPaths = request.RequiredPaths;

        if (request.ValidateChain.HasValue)
            _mtlsOptions.ValidateChain = request.ValidateChain.Value;

        return Ok(new
        {
            enforcement_mode = _mtlsOptions.EnforcementMode.ToString(),
            required_paths = _mtlsOptions.RequiredPaths,
            validate_chain = _mtlsOptions.ValidateChain
        });
    }

    // ── Certificate Pins CRUD ────────────────────────────────────────

    /// <summary>
    /// Lists all certificate pins for the current tenant.
    /// </summary>
    [HttpGet("pins")]
    public async Task<IActionResult> ListPins(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        List<CertificatePin> pins = await _db.Set<CertificatePin>()
            .Where(p => p.TenantId == tenantId)
            .OrderByDescending(p => p.CreatedAt)
            .ToListAsync(ct);

        return Ok(pins.Select(MapPinResponse));
    }

    /// <summary>
    /// Gets a certificate pin by ID.
    /// </summary>
    [HttpGet("pins/{id:guid}")]
    public async Task<IActionResult> GetPin(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        CertificatePin? pin = await _db.Set<CertificatePin>()
            .FirstOrDefaultAsync(p => p.Id == id && p.TenantId == tenantId, ct);

        if (pin is null)
            return NotFound(ProblemDetailsFor("Certificate pin not found."));

        return Ok(MapPinResponse(pin));
    }

    /// <summary>
    /// Creates a new certificate pin.
    /// </summary>
    [HttpPost("pins")]
    public async Task<IActionResult> CreatePin(
        [FromBody] CreateCertificatePinRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Thumbprint))
            return BadRequest(ProblemDetailsFor("thumbprint is required."));

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var pinDto = new CertificatePinDto(
            request.Thumbprint,
            request.PinType ?? "sha256",
            request.SubjectDn,
            request.ClientId);

        await _pinningService.AddPinAsync(pinDto, tenantId, ct);

        // Retrieve the newly created pin to return
        CertificatePin? created = await _db.Set<CertificatePin>()
            .Where(p => p.TenantId == tenantId && p.Thumbprint == request.Thumbprint)
            .OrderByDescending(p => p.CreatedAt)
            .FirstOrDefaultAsync(ct);

        if (created is null)
            return StatusCode(500, ProblemDetailsFor("Pin creation failed."));

        return CreatedAtAction(
            nameof(GetPin),
            new { id = created.Id },
            MapPinResponse(created));
    }

    /// <summary>
    /// Deletes a certificate pin.
    /// </summary>
    [HttpDelete("pins/{id:guid}")]
    public async Task<IActionResult> DeletePin(Guid id, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        CertificatePin? pin = await _db.Set<CertificatePin>()
            .FirstOrDefaultAsync(p => p.Id == id && p.TenantId == tenantId, ct);

        if (pin is null)
            return NotFound(ProblemDetailsFor("Certificate pin not found."));

        await _pinningService.RemovePinAsync(id, ct);

        return NoContent();
    }

    // ── Helpers ───────────────────────────────────────────────────────

    private static object MapTrustedCertResponse(TrustedCertificate cert) => new
    {
        id = cert.Id,
        subject_dn = cert.SubjectDn,
        issuer_dn = cert.IssuerDn,
        thumbprint = cert.Thumbprint,
        certificate_pem = cert.CertificatePem,
        is_active = cert.IsActive,
        expires_at = cert.ExpiresAt,
        created_at = cert.CreatedAt
    };

    private static object MapPinResponse(CertificatePin pin) => new
    {
        id = pin.Id,
        thumbprint = pin.Thumbprint,
        pin_type = pin.PinType,
        subject_dn = pin.SubjectDn,
        client_id = pin.ClientId,
        is_active = pin.IsActive,
        created_at = pin.CreatedAt
    };

    private static object ProblemDetailsFor(string detail) => new
    {
        type = "https://tools.ietf.org/html/rfc7807",
        title = "An error occurred",
        detail
    };
}

// ── Request DTOs ─────────────────────────────────────────────────────

/// <summary>Request to add a trusted certificate.</summary>
public sealed record CreateTrustedCertificateRequest
{
    /// <summary>PEM-encoded certificate (public key only).</summary>
    public string CertificatePem { get; init; } = string.Empty;
    /// <summary>Subject distinguished name.</summary>
    public string? SubjectDn { get; init; }
    /// <summary>Issuer distinguished name.</summary>
    public string? IssuerDn { get; init; }
    /// <summary>SHA-1 thumbprint (hex).</summary>
    public string? Thumbprint { get; init; }
    /// <summary>Whether the certificate is active. Defaults to true.</summary>
    public bool? IsActive { get; init; }
    /// <summary>Certificate expiry date.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }
}

/// <summary>Request to update a trusted certificate.</summary>
public sealed record UpdateTrustedCertificateRequest
{
    /// <summary>Subject distinguished name.</summary>
    public string? SubjectDn { get; init; }
    /// <summary>Issuer distinguished name.</summary>
    public string? IssuerDn { get; init; }
    /// <summary>SHA-1 thumbprint (hex).</summary>
    public string? Thumbprint { get; init; }
    /// <summary>PEM-encoded certificate.</summary>
    public string? CertificatePem { get; init; }
    /// <summary>Active status.</summary>
    public bool? IsActive { get; init; }
    /// <summary>Expiry date.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }
}

/// <summary>Request to update mTLS configuration.</summary>
public sealed record UpdateMtlsConfigRequest
{
    /// <summary>Enforcement mode: None, Optional, or Required.</summary>
    public string? EnforcementMode { get; init; }
    /// <summary>Path prefixes requiring mTLS.</summary>
    public List<string>? RequiredPaths { get; init; }
    /// <summary>Whether to validate the full certificate chain.</summary>
    public bool? ValidateChain { get; init; }
}

/// <summary>Request to create a certificate pin.</summary>
public sealed record CreateCertificatePinRequest
{
    /// <summary>The pin value (SHA-256 hash or thumbprint).</summary>
    public string Thumbprint { get; init; } = string.Empty;
    /// <summary>Pin type: "sha256" or "thumbprint". Defaults to "sha256".</summary>
    public string? PinType { get; init; }
    /// <summary>Optional subject DN filter.</summary>
    public string? SubjectDn { get; init; }
    /// <summary>Optional OAuth client ID scope.</summary>
    public Guid? ClientId { get; init; }
}
