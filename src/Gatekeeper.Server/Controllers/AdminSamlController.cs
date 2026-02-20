using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for SAML 2.0 configuration management including IdP and SP configurations,
/// metadata upload/download, and federation testing.
/// </summary>
[FeatureGate(FeatureGateKeys.Saml)]
[ApiController]
[Route("api/v1/admin/saml")]
public sealed class AdminSamlController : ControllerBase
{
    private readonly ISamlMetadataService _metadataService;
    private readonly ITenantProvider _tenantProvider;
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<AdminSamlController> _logger;

    public AdminSamlController(
        ISamlMetadataService metadataService,
        ITenantProvider tenantProvider,
        GatekeeperDbContext db,
        ILogger<AdminSamlController> logger)
    {
        _metadataService = metadataService;
        _tenantProvider = tenantProvider;
        _db = db;
        _logger = logger;
    }

    // ── SAML IdP Configurations (external IdPs) ─────────────────────

    /// <summary>Lists all SAML Identity Provider configurations.</summary>
    [HttpGet("idp-configs")]
    public async Task<IActionResult> ListIdpConfigs(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        List<SamlIdentityProviderConfig> configs = await _db.SamlIdentityProviderConfigs
            .Where(c => c.TenantId == tenantId)
            .OrderBy(c => c.CreatedAt)
            .ToListAsync(ct);

        return Ok(configs.Select(MapIdpConfigToResponse));
    }

    /// <summary>Gets a SAML Identity Provider configuration by ID.</summary>
    [HttpGet("idp-configs/{id:guid}")]
    public async Task<IActionResult> GetIdpConfig(Guid id, CancellationToken ct)
    {
        SamlIdentityProviderConfig? config = await _db.SamlIdentityProviderConfigs
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (config is null)
            return NotFound(ProblemDetailsFor(404, "SAML IdP configuration not found."));

        return Ok(MapIdpConfigToResponse(config));
    }

    /// <summary>Creates a new SAML Identity Provider configuration.</summary>
    [HttpPost("idp-configs")]
    public async Task<IActionResult> CreateIdpConfig(
        [FromBody] CreateSamlIdpConfigRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var config = new SamlIdentityProviderConfig
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            IdentityProviderId = request.IdentityProviderId,
            EntityId = request.EntityId,
            SingleSignOnServiceUrl = request.SingleSignOnServiceUrl,
            SingleLogoutServiceUrl = request.SingleLogoutServiceUrl,
            SigningCertificatePem = request.SigningCertificatePem,
            SamlBinding = request.SamlBinding,
            WantAuthnRequestsSigned = request.WantAuthnRequestsSigned,
            AttributeMappingsJson = request.AttributeMappingsJson,
            MetadataUrl = request.MetadataUrl,
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.SamlIdentityProviderConfigs.Add(config);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created SAML IdP config {ConfigId} for entity {EntityId}",
            config.Id, config.EntityId);

        return CreatedAtAction(
            nameof(GetIdpConfig),
            new { id = config.Id },
            MapIdpConfigToResponse(config));
    }

    /// <summary>Updates an existing SAML Identity Provider configuration.</summary>
    [HttpPut("idp-configs/{id:guid}")]
    public async Task<IActionResult> UpdateIdpConfig(
        Guid id, [FromBody] UpdateSamlIdpConfigRequest request, CancellationToken ct)
    {
        SamlIdentityProviderConfig? config = await _db.SamlIdentityProviderConfigs
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (config is null)
            return NotFound(ProblemDetailsFor(404, "SAML IdP configuration not found."));

        if (request.EntityId is not null) config.EntityId = request.EntityId;
        if (request.SingleSignOnServiceUrl is not null) config.SingleSignOnServiceUrl = request.SingleSignOnServiceUrl;
        if (request.SingleLogoutServiceUrl is not null) config.SingleLogoutServiceUrl = request.SingleLogoutServiceUrl;
        if (request.SigningCertificatePem is not null) config.SigningCertificatePem = request.SigningCertificatePem;
        if (request.SamlBinding.HasValue) config.SamlBinding = request.SamlBinding.Value;
        if (request.WantAuthnRequestsSigned.HasValue) config.WantAuthnRequestsSigned = request.WantAuthnRequestsSigned.Value;
        if (request.AttributeMappingsJson is not null) config.AttributeMappingsJson = request.AttributeMappingsJson;
        if (request.MetadataUrl is not null) config.MetadataUrl = request.MetadataUrl;
        if (request.IsActive.HasValue) config.IsActive = request.IsActive.Value;

        config.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        return Ok(MapIdpConfigToResponse(config));
    }

    /// <summary>Deletes a SAML Identity Provider configuration.</summary>
    [HttpDelete("idp-configs/{id:guid}")]
    public async Task<IActionResult> DeleteIdpConfig(Guid id, CancellationToken ct)
    {
        SamlIdentityProviderConfig? config = await _db.SamlIdentityProviderConfigs
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (config is null)
            return NotFound(ProblemDetailsFor(404, "SAML IdP configuration not found."));

        _db.SamlIdentityProviderConfigs.Remove(config);
        await _db.SaveChangesAsync(ct);

        return NoContent();
    }

    /// <summary>Imports SAML IdP configuration from a metadata XML document.</summary>
    [HttpPost("idp-configs/import-metadata")]
    public async Task<IActionResult> ImportIdpMetadata(
        [FromBody] ImportSamlMetadataRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.MetadataXml))
            return BadRequest(ProblemDetailsFor(400, "MetadataXml is required."));

        try
        {
            SamlMetadataDto metadata = await _metadataService.ParseMetadataAsync(
                request.MetadataXml, ct);

            return Ok(new
            {
                metadata.EntityId,
                metadata.SingleSignOnServiceUrl,
                metadata.SingleLogoutServiceUrl,
                metadata.SigningCertificates,
                metadata.NameIdFormats,
                metadata.WantAuthnRequestsSigned,
                Message = "Metadata parsed successfully. Use the extracted values to create an IdP configuration."
            });
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "Failed to parse SAML metadata");
            return BadRequest(ProblemDetailsFor(400, $"Invalid metadata: {ex.Message}"));
        }
    }

    // ── SAML SP Configurations (Gatekeeper acts as IdP) ─────────────

    /// <summary>Lists all SAML Service Provider configurations.</summary>
    [HttpGet("sp-configs")]
    public async Task<IActionResult> ListSpConfigs(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
        List<SamlServiceProviderConfig> configs = await _db.SamlServiceProviderConfigs
            .Where(c => c.TenantId == tenantId)
            .OrderBy(c => c.CreatedAt)
            .ToListAsync(ct);

        return Ok(configs.Select(MapSpConfigToResponse));
    }

    /// <summary>Gets a SAML Service Provider configuration by ID.</summary>
    [HttpGet("sp-configs/{id:guid}")]
    public async Task<IActionResult> GetSpConfig(Guid id, CancellationToken ct)
    {
        SamlServiceProviderConfig? config = await _db.SamlServiceProviderConfigs
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (config is null)
            return NotFound(ProblemDetailsFor(404, "SAML SP configuration not found."));

        return Ok(MapSpConfigToResponse(config));
    }

    /// <summary>Creates a new SAML Service Provider configuration.</summary>
    [HttpPost("sp-configs")]
    public async Task<IActionResult> CreateSpConfig(
        [FromBody] CreateSamlSpConfigRequest request, CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var config = new SamlServiceProviderConfig
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            EntityId = request.EntityId,
            AssertionConsumerServiceUrl = request.AssertionConsumerServiceUrl,
            SingleLogoutServiceUrl = request.SingleLogoutServiceUrl,
            SigningCertificateThumbprint = request.SigningCertificateThumbprint,
            WantAssertionsSigned = request.WantAssertionsSigned,
            WantResponseSigned = request.WantResponseSigned,
            NameIdFormat = request.NameIdFormat,
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.SamlServiceProviderConfigs.Add(config);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("Created SAML SP config {ConfigId} for entity {EntityId}",
            config.Id, config.EntityId);

        return CreatedAtAction(
            nameof(GetSpConfig),
            new { id = config.Id },
            MapSpConfigToResponse(config));
    }

    /// <summary>Updates an existing SAML Service Provider configuration.</summary>
    [HttpPut("sp-configs/{id:guid}")]
    public async Task<IActionResult> UpdateSpConfig(
        Guid id, [FromBody] UpdateSamlSpConfigRequest request, CancellationToken ct)
    {
        SamlServiceProviderConfig? config = await _db.SamlServiceProviderConfigs
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (config is null)
            return NotFound(ProblemDetailsFor(404, "SAML SP configuration not found."));

        if (request.EntityId is not null) config.EntityId = request.EntityId;
        if (request.AssertionConsumerServiceUrl is not null) config.AssertionConsumerServiceUrl = request.AssertionConsumerServiceUrl;
        if (request.SingleLogoutServiceUrl is not null) config.SingleLogoutServiceUrl = request.SingleLogoutServiceUrl;
        if (request.SigningCertificateThumbprint is not null) config.SigningCertificateThumbprint = request.SigningCertificateThumbprint;
        if (request.WantAssertionsSigned.HasValue) config.WantAssertionsSigned = request.WantAssertionsSigned.Value;
        if (request.WantResponseSigned.HasValue) config.WantResponseSigned = request.WantResponseSigned.Value;
        if (request.NameIdFormat.HasValue) config.NameIdFormat = request.NameIdFormat.Value;
        if (request.IsActive.HasValue) config.IsActive = request.IsActive.Value;

        config.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        return Ok(MapSpConfigToResponse(config));
    }

    /// <summary>Deletes a SAML Service Provider configuration.</summary>
    [HttpDelete("sp-configs/{id:guid}")]
    public async Task<IActionResult> DeleteSpConfig(Guid id, CancellationToken ct)
    {
        SamlServiceProviderConfig? config = await _db.SamlServiceProviderConfigs
            .FirstOrDefaultAsync(c => c.Id == id, ct);

        if (config is null)
            return NotFound(ProblemDetailsFor(404, "SAML SP configuration not found."));

        _db.SamlServiceProviderConfigs.Remove(config);
        await _db.SaveChangesAsync(ct);

        return NoContent();
    }

    /// <summary>Downloads the Gatekeeper SP metadata XML for use by external IdPs.</summary>
    [HttpGet("sp-metadata")]
    [Produces("application/xml")]
    public async Task<IActionResult> GetSpMetadata(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        try
        {
            string metadataXml = await _metadataService.GenerateSpMetadataAsync(tenantId, ct);
            return Content(metadataXml, "application/xml");
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "Failed to generate SP metadata");
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    /// <summary>Downloads the Gatekeeper IdP metadata XML for use by external SPs.</summary>
    [HttpGet("idp-metadata")]
    [Produces("application/xml")]
    public async Task<IActionResult> GetIdpMetadata(CancellationToken ct)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        try
        {
            string metadataXml = await _metadataService.GenerateIdpMetadataAsync(tenantId, ct);
            return Content(metadataXml, "application/xml");
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "Failed to generate IdP metadata");
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    // ── Mapping Helpers ─────────────────────────────────────────────

    private static object MapIdpConfigToResponse(SamlIdentityProviderConfig c) => new
    {
        c.Id,
        c.TenantId,
        c.IdentityProviderId,
        c.EntityId,
        c.SingleSignOnServiceUrl,
        c.SingleLogoutServiceUrl,
        c.SigningCertificatePem,
        SamlBinding = c.SamlBinding.ToString(),
        c.WantAuthnRequestsSigned,
        c.AttributeMappingsJson,
        c.MetadataUrl,
        c.IsActive,
        c.CreatedAt,
        c.UpdatedAt
    };

    private static object MapSpConfigToResponse(SamlServiceProviderConfig c) => new
    {
        c.Id,
        c.TenantId,
        c.EntityId,
        c.AssertionConsumerServiceUrl,
        c.SingleLogoutServiceUrl,
        c.SigningCertificateThumbprint,
        c.WantAssertionsSigned,
        c.WantResponseSigned,
        NameIdFormat = c.NameIdFormat.ToString(),
        c.IsActive,
        c.CreatedAt,
        c.UpdatedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status switch
        {
            400 => "Bad Request",
            404 => "Not Found",
            _ => "Error"
        },
        status,
        detail
    };
}

// ── Request DTOs ────────────────────────────────────────────────────

/// <summary>Request DTO for creating a SAML IdP configuration.</summary>
public sealed record CreateSamlIdpConfigRequest
{
    public Guid IdentityProviderId { get; init; }
    public string EntityId { get; init; } = string.Empty;
    public string SingleSignOnServiceUrl { get; init; } = string.Empty;
    public string? SingleLogoutServiceUrl { get; init; }
    public string SigningCertificatePem { get; init; } = string.Empty;
    public SamlBinding SamlBinding { get; init; }
    public bool WantAuthnRequestsSigned { get; init; }
    public string? AttributeMappingsJson { get; init; }
    public string? MetadataUrl { get; init; }
}

/// <summary>Request DTO for updating a SAML IdP configuration.</summary>
public sealed record UpdateSamlIdpConfigRequest
{
    public string? EntityId { get; init; }
    public string? SingleSignOnServiceUrl { get; init; }
    public string? SingleLogoutServiceUrl { get; init; }
    public string? SigningCertificatePem { get; init; }
    public SamlBinding? SamlBinding { get; init; }
    public bool? WantAuthnRequestsSigned { get; init; }
    public string? AttributeMappingsJson { get; init; }
    public string? MetadataUrl { get; init; }
    public bool? IsActive { get; init; }
}

/// <summary>Request DTO for importing SAML metadata XML.</summary>
public sealed record ImportSamlMetadataRequest
{
    public string MetadataXml { get; init; } = string.Empty;
}

/// <summary>Request DTO for creating a SAML SP configuration.</summary>
public sealed record CreateSamlSpConfigRequest
{
    public string EntityId { get; init; } = string.Empty;
    public string AssertionConsumerServiceUrl { get; init; } = string.Empty;
    public string? SingleLogoutServiceUrl { get; init; }
    public string? SigningCertificateThumbprint { get; init; }
    public bool WantAssertionsSigned { get; init; } = true;
    public bool WantResponseSigned { get; init; } = true;
    public SamlNameIdFormat NameIdFormat { get; init; } = SamlNameIdFormat.EmailAddress;
}

/// <summary>Request DTO for updating a SAML SP configuration.</summary>
public sealed record UpdateSamlSpConfigRequest
{
    public string? EntityId { get; init; }
    public string? AssertionConsumerServiceUrl { get; init; }
    public string? SingleLogoutServiceUrl { get; init; }
    public string? SigningCertificateThumbprint { get; init; }
    public bool? WantAssertionsSigned { get; init; }
    public bool? WantResponseSigned { get; init; }
    public SamlNameIdFormat? NameIdFormat { get; init; }
    public bool? IsActive { get; init; }
}
