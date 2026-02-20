using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;
using KeyNotFoundException = System.Collections.Generic.KeyNotFoundException;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for impersonation / act-as-user functionality.
/// Allows administrators to obtain short-lived access tokens that
/// act on behalf of a target user, with full audit trail.
/// </summary>
[FeatureGate(FeatureGateKeys.Impersonation)]
[ApiController]
[Route("api/v1/admin")]
public sealed class ImpersonationController : ControllerBase
{
    private readonly IImpersonationService _impersonationService;
    private readonly IUserService _userService;
    private readonly ITenantProvider _tenantProvider;

    /// <summary>
    /// Initializes a new instance of <see cref="ImpersonationController"/>.
    /// </summary>
    public ImpersonationController(
        IImpersonationService impersonationService,
        IUserService userService,
        ITenantProvider tenantProvider)
    {
        _impersonationService = impersonationService;
        _userService = userService;
        _tenantProvider = tenantProvider;
    }

    /// <summary>
    /// Starts impersonating a user. Returns a short-lived access token
    /// with RFC 8693 §4.1 <c>act</c> claim identifying the acting admin.
    /// </summary>
    /// <param name="userId">The target user ID to impersonate.</param>
    /// <param name="request">Optional request body with client_id override.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Access token, expiration, and impersonation session ID.</returns>
    [HttpPost("users/{userId:guid}/impersonate")]
    public async Task<IActionResult> StartImpersonation(
        Guid userId,
        [FromBody] StartImpersonationRequest? request,
        CancellationToken ct)
    {
        // Verify target user exists
        User? targetUser = await _userService.FindByIdAsync(userId, ct);
        if (targetUser is null)
        {
            return NotFound(ProblemDetailsFor(404, "Target user not found."));
        }

        // Use a default admin client ID if not provided
        string clientId = request?.ClientId ?? "gatekeeper-admin";

        // For Phase 1, use a placeholder admin user ID.
        // In production, this would come from the authenticated admin's identity.
        // TODO:HOOK:PRE_IMPERSONATION — Phase 5: Pre-impersonation validation hook
        Guid adminUserId = GetAdminUserId();

        try
        {
            ImpersonationResult result = await _impersonationService.StartImpersonationAsync(
                adminUserId, userId, clientId, ct);

            return Ok(new
            {
                access_token = result.AccessToken,
                expires_at = result.ExpiresAt,
                impersonation_session_id = result.ImpersonationSessionId
            });
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    /// <summary>
    /// Lists impersonation sessions with optional filtering.
    /// </summary>
    /// <param name="activeOnly">If true, returns only active sessions.</param>
    /// <param name="limit">Maximum number of sessions to return (default 25).</param>
    /// <param name="offset">Number of sessions to skip (default 0).</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpGet("impersonation-sessions")]
    public async Task<IActionResult> ListSessions(
        [FromQuery(Name = "active_only")] bool activeOnly = false,
        [FromQuery] int limit = 25,
        [FromQuery] int offset = 0,
        CancellationToken ct = default)
    {
        IReadOnlyList<ImpersonationSession> sessions;

        if (activeOnly)
        {
            sessions = await _impersonationService.GetActiveSessionsAsync(ct);
        }
        else
        {
            sessions = await _impersonationService.GetSessionHistoryAsync(limit, offset, ct);
        }

        return Ok(sessions.Select(MapToDto));
    }

    /// <summary>
    /// Revokes an active impersonation session.
    /// </summary>
    /// <param name="id">The impersonation session ID to revoke.</param>
    /// <param name="ct">Cancellation token.</param>
    [HttpPost("impersonation-sessions/{id:guid}/revoke")]
    public async Task<IActionResult> RevokeSession(Guid id, CancellationToken ct)
    {
        try
        {
            await _impersonationService.RevokeImpersonationAsync(id, ct);
            return NoContent();
        }
        catch (KeyNotFoundException)
        {
            return NotFound(ProblemDetailsFor(404, "Impersonation session not found."));
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    // ── Helpers ────────────────────────────────────────────────────

    /// <summary>
    /// Gets the admin user ID for the current request.
    /// Phase 1 uses the bootstrap API key without a specific user context,
    /// so we generate a deterministic admin ID from the tenant.
    /// </summary>
    private Guid GetAdminUserId()
    {
        // In a full implementation, this would be extracted from the
        // authenticated admin's session/token. For Phase 1 bootstrap
        // API key auth, we use a well-known admin GUID.
        return Guid.Parse("00000000-0000-0000-0000-000000000001");
    }

    private static ImpersonationSessionDto MapToDto(ImpersonationSession session) =>
        new(
            Id: session.Id,
            AdminUserId: session.AdminUserId,
            TargetUserId: session.TargetUserId,
            ClientId: session.ClientId,
            IsActive: session.IsActive,
            RevokedReason: session.RevokedReason,
            CreatedAt: session.CreatedAt,
            ExpiresAt: session.ExpiresAt,
            RevokedAt: session.RevokedAt,
            EndedAt: session.EndedAt
        );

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

/// <summary>
/// Request DTO for starting an impersonation session.
/// </summary>
public sealed record StartImpersonationRequest
{
    /// <summary>Optional OAuth client ID context for the impersonation token.</summary>
    public string? ClientId { get; init; }
}
