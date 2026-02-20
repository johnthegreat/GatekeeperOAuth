using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Endpoints for the administrator-gated sign-up approval workflow.
///
/// Public endpoint:
///   POST /api/v1/auth/signup/request — submit a sign-up approval request.
///   The /api/v1/auth/ prefix exempts this route from CSRF and admin-key middleware.
///
/// Admin-only endpoints (require X-Api-Key):
///   GET  /api/v1/admin/approvals                — list approvals (paginated, optional status filter)
///   GET  /api/v1/admin/approvals/{id}            — get approval by ID
///   POST /api/v1/admin/approvals/{id}/approve    — approve a pending request
///   POST /api/v1/admin/approvals/{id}/reject     — reject a pending request
/// </summary>
[ApiController]
public sealed class SignUpApprovalController : ControllerBase
{
    private readonly ISignUpApprovalService _approvalService;

    /// <summary>
    /// Initializes a new instance of <see cref="SignUpApprovalController"/>.
    /// </summary>
    public SignUpApprovalController(ISignUpApprovalService approvalService)
    {
        _approvalService = approvalService;
    }

    // ── Public: submit sign-up request ───────────────────────────

    /// <summary>
    /// Submits a sign-up approval request on behalf of a prospective user.
    /// This endpoint is publicly accessible (no admin key required).
    /// </summary>
    /// <param name="request">The sign-up request payload.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>202 Accepted with the created approval details.</returns>
    [HttpPost("api/v1/auth/signup/request")]
    public async Task<IActionResult> SubmitRequest(
        [FromBody] SubmitSignUpApprovalRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Email))
            return BadRequest(ProblemDetailsFor(400, "Email is required."));

        SignUpApproval approval = await _approvalService.SubmitAsync(
            request.Email,
            request.DisplayName,
            request.RegistrationData,
            ct);

        return Accepted(MapToResponse(approval));
    }

    // ── Admin: list approvals ────────────────────────────────────

    /// <summary>
    /// Returns a paginated list of sign-up approval requests.
    /// Optionally filtered by <paramref name="status"/>.
    /// </summary>
    /// <param name="status">Optional status filter (Pending, Approved, or Rejected).</param>
    /// <param name="page">One-based page number (default 1).</param>
    /// <param name="pageSize">Items per page (default 20, max 100).</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpGet("api/v1/admin/approvals")]
    public async Task<IActionResult> ListApprovals(
        [FromQuery] ApprovalStatus? status,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 20,
        CancellationToken ct = default)
    {
        if (page < 1)
            return BadRequest(ProblemDetailsFor(400, "Page must be >= 1."));

        pageSize = Math.Clamp(pageSize, 1, 100);

        List<SignUpApproval> approvals = await _approvalService.ListAsync(status, page, pageSize, ct);
        return Ok(approvals.Select(MapToResponse));
    }

    // ── Admin: get approval by ID ────────────────────────────────

    /// <summary>
    /// Returns a single sign-up approval request by its unique identifier.
    /// </summary>
    /// <param name="id">The approval request identifier.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpGet("api/v1/admin/approvals/{id:guid}")]
    public async Task<IActionResult> GetApproval(Guid id, CancellationToken ct)
    {
        SignUpApproval? approval = await _approvalService.GetByIdAsync(id, ct);

        if (approval is null)
            return NotFound(ProblemDetailsFor(404, $"Sign-up approval '{id}' not found."));

        return Ok(MapToResponse(approval));
    }

    // ── Admin: approve ───────────────────────────────────────────

    /// <summary>
    /// Approves a pending sign-up approval request.
    /// </summary>
    /// <param name="id">The approval request identifier.</param>
    /// <param name="request">Optional reviewer notes.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpPost("api/v1/admin/approvals/{id:guid}/approve")]
    public async Task<IActionResult> ApproveRequest(
        Guid id,
        [FromBody] ReviewSignUpApprovalRequest? request,
        CancellationToken ct)
    {
        // Use a stable sentinel reviewer ID for the bootstrap admin key scenario.
        // In a future phase this will be replaced by the authenticated user's ID.
        Guid reviewerId = Guid.Parse("00000000-0000-0000-0000-000000000001");

        try
        {
            SignUpApproval approval = await _approvalService.ApproveAsync(id, reviewerId, request?.Notes, ct);
            return Ok(MapToResponse(approval));
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("cannot be reviewed"))
        {
            return Conflict(ProblemDetailsFor(409, ex.Message));
        }
    }

    // ── Admin: reject ────────────────────────────────────────────

    /// <summary>
    /// Rejects a pending sign-up approval request.
    /// </summary>
    /// <param name="id">The approval request identifier.</param>
    /// <param name="request">Optional reviewer notes.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpPost("api/v1/admin/approvals/{id:guid}/reject")]
    public async Task<IActionResult> RejectRequest(
        Guid id,
        [FromBody] ReviewSignUpApprovalRequest? request,
        CancellationToken ct)
    {
        Guid reviewerId = Guid.Parse("00000000-0000-0000-0000-000000000001");

        try
        {
            SignUpApproval approval = await _approvalService.RejectAsync(id, reviewerId, request?.Notes, ct);
            return Ok(MapToResponse(approval));
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("cannot be reviewed"))
        {
            return Conflict(ProblemDetailsFor(409, ex.Message));
        }
    }

    // ── Helpers ──────────────────────────────────────────────────

    private static object MapToResponse(SignUpApproval a) => new
    {
        a.Id,
        a.TenantId,
        a.Email,
        a.DisplayName,
        Status = a.Status.ToString(),
        a.ReviewerNotes,
        a.ReviewedByUserId,
        a.RequestedAt,
        a.ReviewedAt
        // RegistrationData intentionally excluded from list/detail responses
        // to avoid leaking potentially sensitive payload data to admins by default.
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

/// <summary>Request DTO for submitting a sign-up approval request.</summary>
public sealed record SubmitSignUpApprovalRequest
{
    /// <summary>Email address of the prospective user. Required.</summary>
    public string Email { get; init; } = string.Empty;

    /// <summary>Optional display name provided by the prospective user.</summary>
    public string? DisplayName { get; init; }

    /// <summary>
    /// Optional JSON blob containing the original registration payload.
    /// Stored for auditing and potential replay upon approval.
    /// </summary>
    public string? RegistrationData { get; init; }
}

/// <summary>Request DTO for an admin approval or rejection decision.</summary>
public sealed record ReviewSignUpApprovalRequest
{
    /// <summary>Optional notes from the reviewing admin explaining the decision.</summary>
    public string? Notes { get; init; }
}
