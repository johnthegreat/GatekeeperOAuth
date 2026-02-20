using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Endpoints for Data Processing Agreements (DPAs).
/// Admin CRUD endpoints and user acceptance endpoints.
/// All errors are returned in RFC 7807 Problem Details format.
/// </summary>
[ApiController]
public sealed class DpaController : ControllerBase
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<DpaController> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="DpaController"/>.
    /// </summary>
    public DpaController(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<DpaController> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    // ── GET /api/v1/admin/dpa ────────────────────────────────────────

    /// <summary>Returns all Data Processing Agreements, optionally filtered by active status.</summary>
    [HttpGet("api/v1/admin/dpa")]
    public async Task<IActionResult> ListAgreements(
        [FromQuery] bool? activeOnly = null,
        CancellationToken ct = default)
    {
        IQueryable<DataProcessingAgreement> query = _db.DataProcessingAgreements.AsNoTracking();

        if (activeOnly == true)
            query = query.Where(d => d.IsActive);

        List<DataProcessingAgreement> agreements = await query
            .OrderByDescending(d => d.CreatedAt)
            .ToListAsync(ct);

        return Ok(agreements.Select(MapToResponse));
    }

    // ── GET /api/v1/admin/dpa/{id} ──────────────────────────────────

    /// <summary>Returns a single Data Processing Agreement by ID.</summary>
    [HttpGet("api/v1/admin/dpa/{id:guid}")]
    public async Task<IActionResult> GetAgreement(Guid id, CancellationToken ct)
    {
        DataProcessingAgreement? agreement = await _db.DataProcessingAgreements
            .AsNoTracking()
            .FirstOrDefaultAsync(d => d.Id == id, ct);

        if (agreement is null)
            return NotFound(ProblemDetailsFor(404, $"DPA {id} not found."));

        return Ok(MapToResponse(agreement));
    }

    // ── POST /api/v1/admin/dpa ───────────────────────────────────────

    /// <summary>Creates a new Data Processing Agreement.</summary>
    [HttpPost("api/v1/admin/dpa")]
    public async Task<IActionResult> CreateAgreement(
        [FromBody] CreateDpaRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Title))
            return BadRequest(ProblemDetailsFor(400, "Title is required."));

        if (string.IsNullOrWhiteSpace(request.Version))
            return BadRequest(ProblemDetailsFor(400, "Version is required."));

        if (string.IsNullOrWhiteSpace(request.Content))
            return BadRequest(ProblemDetailsFor(400, "Content is required."));

        Guid? tenantId = _tenantProvider.GetCurrentTenantId();
        DateTime now = DateTime.UtcNow;

        var agreement = new DataProcessingAgreement
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Title = request.Title.Trim(),
            Content = request.Content,
            Version = request.Version.Trim(),
            IsActive = request.IsActive,
            CreatedAt = now,
            UpdatedAt = now
        };

        _db.DataProcessingAgreements.Add(agreement);

        try
        {
            await _db.SaveChangesAsync(ct);
        }
        catch (Exception ex) when (ex.Message.Contains("UNIQUE") || ex.Message.Contains("duplicate"))
        {
            return Conflict(ProblemDetailsFor(409, $"A DPA with version '{request.Version}' already exists."));
        }

        _logger.LogInformation("DPA {DpaId} (version {Version}) created", agreement.Id, agreement.Version);

        return CreatedAtAction(
            nameof(GetAgreement),
            new { id = agreement.Id },
            MapToResponse(agreement));
    }

    // ── PUT /api/v1/admin/dpa/{id} ──────────────────────────────────

    /// <summary>Updates an existing Data Processing Agreement.</summary>
    [HttpPut("api/v1/admin/dpa/{id:guid}")]
    public async Task<IActionResult> UpdateAgreement(
        Guid id,
        [FromBody] UpdateDpaRequest request,
        CancellationToken ct)
    {
        DataProcessingAgreement? agreement = await _db.DataProcessingAgreements
            .FirstOrDefaultAsync(d => d.Id == id, ct);

        if (agreement is null)
            return NotFound(ProblemDetailsFor(404, $"DPA {id} not found."));

        if (request.Title is not null)
            agreement.Title = request.Title.Trim();

        if (request.Content is not null)
            agreement.Content = request.Content;

        if (request.Version is not null)
            agreement.Version = request.Version.Trim();

        if (request.IsActive.HasValue)
            agreement.IsActive = request.IsActive.Value;

        agreement.UpdatedAt = DateTime.UtcNow;

        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("DPA {DpaId} updated", id);
        return Ok(MapToResponse(agreement));
    }

    // ── POST /api/v1/dpa/{id}/accept ────────────────────────────────

    /// <summary>
    /// Records a user's acceptance of a Data Processing Agreement.
    /// Publishes a <see cref="EventType.DpaAccepted"/> domain event.
    /// </summary>
    /// <param name="id">The DPA identifier.</param>
    /// <param name="request">Acceptance request containing the user ID.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpPost("api/v1/dpa/{id:guid}/accept")]
    public async Task<IActionResult> AcceptAgreement(
        Guid id,
        [FromBody] DpaAcceptanceRequest request,
        CancellationToken ct)
    {
        DataProcessingAgreement? agreement = await _db.DataProcessingAgreements
            .FirstOrDefaultAsync(d => d.Id == id, ct);

        if (agreement is null)
            return NotFound(ProblemDetailsFor(404, $"DPA {id} not found."));

        bool alreadyAccepted = await _db.DpaAcceptances
            .AnyAsync(a => a.UserId == request.UserId && a.DataProcessingAgreementId == id, ct);

        if (alreadyAccepted)
            return Conflict(ProblemDetailsFor(409, "User has already accepted this agreement."));

        string? ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();

        var acceptance = new DpaAcceptance
        {
            Id = Guid.NewGuid(),
            UserId = request.UserId,
            DataProcessingAgreementId = id,
            AcceptedAt = DateTime.UtcNow,
            IpAddress = ipAddress
        };

        _db.DpaAcceptances.Add(acceptance);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.DpaAccepted,
            _tenantProvider.GetCurrentTenantId(),
            ActorType.User,
            request.UserId.ToString(),
            "DataProcessingAgreement",
            id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["dpa_version"] = agreement.Version,
                ["ip_address"] = ipAddress ?? "unknown"
            }), ct);

        _logger.LogInformation(
            "User {UserId} accepted DPA {DpaId} (version {Version})",
            request.UserId, id, agreement.Version);

        return Ok(new
        {
            id = acceptance.Id,
            user_id = acceptance.UserId,
            dpa_id = id,
            dpa_version = agreement.Version,
            accepted_at = acceptance.AcceptedAt
        });
    }

    // ── GET /api/v1/dpa/{id}/acceptance ─────────────────────────────

    /// <summary>
    /// Checks whether a specific user has accepted a Data Processing Agreement.
    /// </summary>
    /// <param name="id">The DPA identifier.</param>
    /// <param name="userId">The user ID to check acceptance for.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpGet("api/v1/dpa/{id:guid}/acceptance")]
    public async Task<IActionResult> GetAcceptance(
        Guid id,
        [FromQuery] Guid userId,
        CancellationToken ct)
    {
        DataProcessingAgreement? agreement = await _db.DataProcessingAgreements
            .AsNoTracking()
            .FirstOrDefaultAsync(d => d.Id == id, ct);

        if (agreement is null)
            return NotFound(ProblemDetailsFor(404, $"DPA {id} not found."));

        DpaAcceptance? acceptance = await _db.DpaAcceptances
            .AsNoTracking()
            .FirstOrDefaultAsync(a => a.UserId == userId && a.DataProcessingAgreementId == id, ct);

        return Ok(new
        {
            dpa_id = id,
            dpa_version = agreement.Version,
            user_id = userId,
            accepted = acceptance is not null,
            accepted_at = acceptance?.AcceptedAt
        });
    }

    // ── Helpers ──────────────────────────────────────────────────────

    private static object MapToResponse(DataProcessingAgreement d) => new
    {
        id = d.Id,
        tenant_id = d.TenantId,
        title = d.Title,
        version = d.Version,
        is_active = d.IsActive,
        content_length = d.Content.Length,
        created_at = d.CreatedAt,
        updated_at = d.UpdatedAt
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

/// <summary>Request DTO for creating a Data Processing Agreement.</summary>
public sealed record CreateDpaRequest
{
    /// <summary>Human-readable title of the agreement.</summary>
    public string Title { get; init; } = string.Empty;

    /// <summary>Full agreement content in Markdown or plain text.</summary>
    public string Content { get; init; } = string.Empty;

    /// <summary>Semantic version identifier (e.g., "1.0").</summary>
    public string Version { get; init; } = string.Empty;

    /// <summary>Whether this agreement version is currently active.</summary>
    public bool IsActive { get; init; }
}

/// <summary>Request DTO for updating a Data Processing Agreement. All fields are optional.</summary>
public sealed record UpdateDpaRequest
{
    /// <summary>New title. Null = no change.</summary>
    public string? Title { get; init; }

    /// <summary>New content. Null = no change.</summary>
    public string? Content { get; init; }

    /// <summary>New version. Null = no change.</summary>
    public string? Version { get; init; }

    /// <summary>New active state. Null = no change.</summary>
    public bool? IsActive { get; init; }
}

/// <summary>Request DTO for recording a user's DPA acceptance.</summary>
public sealed record DpaAcceptanceRequest
{
    /// <summary>The ID of the user accepting the agreement.</summary>
    public Guid UserId { get; init; }
}
