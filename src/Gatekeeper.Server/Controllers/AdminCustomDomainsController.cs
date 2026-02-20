using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for managing custom domains attached to organizations.
/// Supports registration, DNS TXT verification, listing, and deletion.
/// All endpoints require X-Api-Key authentication (AdminApiKeyMiddleware).
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/admin/organizations/{id:guid}/domains")]
public sealed class AdminCustomDomainsController : ControllerBase
{
    private readonly GatekeeperDbContext _db;
    private readonly IOrganizationService _organizationService;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;

    /// <summary>
    /// Initializes a new instance of <see cref="AdminCustomDomainsController"/>.
    /// </summary>
    public AdminCustomDomainsController(
        GatekeeperDbContext db,
        IOrganizationService organizationService,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider)
    {
        _db = db;
        _organizationService = organizationService;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
    }

    /// <summary>
    /// Lists all custom domains registered for the specified organization.
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> ListDomains(Guid id, CancellationToken ct)
    {
        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        List<CustomDomain> domains = await _db.CustomDomains
            .Where(d => d.OrganizationId == id)
            .OrderBy(d => d.Domain)
            .ToListAsync(ct);

        return Ok(domains.Select(MapToResponse));
    }

    /// <summary>
    /// Registers a new custom domain for the specified organization.
    /// Generates a DNS TXT verification token that the domain owner must publish.
    /// </summary>
    [HttpPost]
    public async Task<IActionResult> RegisterDomain(
        Guid id, [FromBody] RegisterCustomDomainRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Domain))
            return BadRequest(ProblemDetailsFor(400, "Domain is required."));

        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        // Check for duplicate domain across all organizations
        bool domainExists = await _db.CustomDomains
            .AnyAsync(d => d.Domain == request.Domain.ToLowerInvariant(), ct);
        if (domainExists)
            return Conflict(ProblemDetailsFor(409, "This domain is already registered."));

        string verificationToken = $"gatekeeper-verify={Guid.NewGuid():N}";

        CustomDomain domain = new()
        {
            Id = Guid.NewGuid(),
            OrganizationId = id,
            Domain = request.Domain.ToLowerInvariant(),
            IsVerified = false,
            VerificationToken = verificationToken,
            CreatedAt = DateTime.UtcNow,
            VerifiedAt = null
        };

        _db.CustomDomains.Add(domain);
        await _db.SaveChangesAsync(ct);

        return CreatedAtAction(
            nameof(ListDomains),
            new { id },
            MapToResponse(domain));
    }

    /// <summary>
    /// Verifies domain ownership by checking the DNS TXT record.
    /// Current implementation stubs verification as always successful.
    /// </summary>
    [HttpPost("{domainId:guid}/verify")]
    public async Task<IActionResult> VerifyDomain(Guid id, Guid domainId, CancellationToken ct)
    {
        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        CustomDomain? domain = await _db.CustomDomains
            .FirstOrDefaultAsync(d => d.Id == domainId && d.OrganizationId == id, ct);
        if (domain is null)
            return NotFound(ProblemDetailsFor(404, "Custom domain not found."));

        if (domain.IsVerified)
            return Ok(MapToResponse(domain));

        // TODO: In production, perform actual DNS TXT record lookup here to confirm
        // the VerificationToken is published at the domain. For now, stub as always succeeds.
        domain.IsVerified = true;
        domain.VerifiedAt = DateTime.UtcNow;

        await _db.SaveChangesAsync(ct);

        // TODO:HOOK:CUSTOM_DOMAIN_VERIFIED — Phase 7: Notify downstream systems of new verified domain
        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.CustomDomainVerified,
            TenantId: _tenantProvider.GetCurrentTenantId(),
            ActorType: ActorType.Admin,
            ActorId: null,
            TargetType: "CustomDomain",
            TargetId: domainId.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: HttpContext.Request.Headers["X-Correlation-ID"].FirstOrDefault(),
            Data: new Dictionary<string, object>
            {
                ["organizationId"] = id.ToString(),
                ["domain"] = domain.Domain
            }), ct);

        return Ok(MapToResponse(domain));
    }

    /// <summary>
    /// Removes a custom domain registration from the specified organization.
    /// </summary>
    [HttpDelete("{domainId:guid}")]
    public async Task<IActionResult> DeleteDomain(Guid id, Guid domainId, CancellationToken ct)
    {
        Organization? org = await _organizationService.FindByIdAsync(id, ct);
        if (org is null)
            return NotFound(ProblemDetailsFor(404, "Organization not found."));

        CustomDomain? domain = await _db.CustomDomains
            .FirstOrDefaultAsync(d => d.Id == domainId && d.OrganizationId == id, ct);
        if (domain is null)
            return NotFound(ProblemDetailsFor(404, "Custom domain not found."));

        _db.CustomDomains.Remove(domain);
        await _db.SaveChangesAsync(ct);

        return NoContent();
    }

    // ── Helpers ───────────────────────────────────────────────────────

    private static object MapToResponse(CustomDomain d) => new
    {
        d.Id,
        d.OrganizationId,
        d.Domain,
        d.IsVerified,
        d.VerificationToken,
        d.CreatedAt,
        d.VerifiedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status switch
        {
            400 => "Bad Request",
            404 => "Not Found",
            409 => "Conflict",
            _ => "Error"
        },
        status,
        detail
    };
}

/// <summary>Request DTO for registering a custom domain.</summary>
public sealed record RegisterCustomDomainRequest
{
    /// <summary>The fully-qualified domain name to register (e.g. "login.acme.com").</summary>
    public string Domain { get; init; } = string.Empty;
}
