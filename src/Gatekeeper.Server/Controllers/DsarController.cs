using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Endpoints for Data Subject Access Requests (DSARs).
/// Admin endpoints require the <c>X-Api-Key</c> header. User submission requires the user ID route param.
/// All errors are returned in RFC 7807 Problem Details format.
/// </summary>
[ApiController]
public sealed class DsarController : ControllerBase
{
    private readonly IDataSubjectRequestService _dsarService;

    /// <summary>
    /// Initializes a new instance of <see cref="DsarController"/>.
    /// </summary>
    public DsarController(IDataSubjectRequestService dsarService)
    {
        _dsarService = dsarService;
    }

    // ── POST /api/v1/users/{id}/dsar ─────────────────────────────────

    /// <summary>Creates a new Data Subject Access Request on behalf of a user.</summary>
    /// <param name="id">The user ID to submit the DSAR for.</param>
    /// <param name="request">DSAR creation request payload.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpPost("api/v1/users/{id:guid}/dsar")]
    public async Task<IActionResult> CreateDsar(
        Guid id,
        [FromBody] CreateDsarRequest request,
        CancellationToken ct)
    {
        try
        {
            DataSubjectRequest dsar = await _dsarService.CreateAsync(id, request.Type, request.Notes, ct);
            return CreatedAtAction(
                nameof(GetDsar),
                new { id = dsar.Id },
                MapToResponse(dsar));
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    // ── GET /api/v1/admin/dsar ───────────────────────────────────────

    /// <summary>Returns a paginated list of all DSARs, optionally filtered by status.</summary>
    /// <param name="page">1-based page number (default: 1).</param>
    /// <param name="pageSize">Items per page (default: 20, max: 100).</param>
    /// <param name="status">Optional status filter.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpGet("api/v1/admin/dsar")]
    public async Task<IActionResult> ListDsars(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 20,
        [FromQuery] DataSubjectRequestStatus? status = null,
        CancellationToken ct = default)
    {
        if (page < 1) page = 1;
        if (pageSize < 1 || pageSize > 100) pageSize = 20;

        List<DataSubjectRequest> dsars = await _dsarService.ListAsync(page, pageSize, status, ct);
        return Ok(new
        {
            page,
            page_size = pageSize,
            items = dsars.Select(MapToResponse)
        });
    }

    // ── GET /api/v1/admin/dsar/{id} ──────────────────────────────────

    /// <summary>Returns the details of a single DSAR by ID.</summary>
    /// <param name="id">The DSAR identifier.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpGet("api/v1/admin/dsar/{id:guid}")]
    public async Task<IActionResult> GetDsar(Guid id, CancellationToken ct)
    {
        DataSubjectRequest? dsar = await _dsarService.GetByIdAsync(id, ct);
        if (dsar is null)
            return NotFound(ProblemDetailsFor(404, $"DSAR {id} not found."));

        return Ok(MapToResponse(dsar));
    }

    // ── POST /api/v1/admin/dsar/{id}/process ────────────────────────

    /// <summary>
    /// Processes (executes) a DSAR. For Export type, gathers and stores user data.
    /// For Delete type, anonymizes the user. For Rectify, marks as completed.
    /// </summary>
    /// <param name="id">The DSAR identifier to process.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpPost("api/v1/admin/dsar/{id:guid}/process")]
    public async Task<IActionResult> ProcessDsar(Guid id, CancellationToken ct)
    {
        try
        {
            DataSubjectRequest dsar = await _dsarService.ProcessAsync(id, ct);
            return Ok(MapToResponse(dsar));
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────

    private static object MapToResponse(DataSubjectRequest r) => new
    {
        r.Id,
        r.UserId,
        r.TenantId,
        type = r.Type.ToString(),
        status = r.Status.ToString(),
        r.Notes,
        has_response_data = r.ResponseData is not null,
        r.CreatedAt,
        r.CompletedAt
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

/// <summary>Request DTO for creating a Data Subject Access Request.</summary>
public sealed record CreateDsarRequest
{
    /// <summary>The type of DSAR (Export, Delete, or Rectify).</summary>
    public DataSubjectRequestType Type { get; init; }

    /// <summary>Optional notes or reason for the request.</summary>
    public string? Notes { get; init; }
}
