using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for user lifecycle management: status transitions, metadata, and admin actions.
/// Errors use RFC 7807 Problem Details format.
/// </summary>
[ApiController]
[Route("api/v1/users/{userId:guid}")]
public sealed class AdminUserLifecycleController : ControllerBase
{
    private readonly IUserLifecycleService _lifecycleService;
    private readonly IUserService _userService;
    private readonly IConsentService _consentService;

    public AdminUserLifecycleController(
        IUserLifecycleService lifecycleService,
        IUserService userService,
        IConsentService consentService)
    {
        _lifecycleService = lifecycleService;
        _userService = userService;
        _consentService = consentService;
    }

    // ── Status Management (3.35 + 3.36) ───────────────────────────

    /// <summary>Gets allowed status transitions for a user.</summary>
    [HttpGet("status/transitions")]
    public async Task<IActionResult> GetAllowedTransitions(Guid userId, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        IReadOnlyList<UserStatus> allowed = _lifecycleService.GetAllowedTransitions(user.Status);

        return Ok(new
        {
            user_id = userId,
            current_status = user.Status.ToString(),
            allowed_transitions = allowed.Select(s => s.ToString())
        });
    }

    /// <summary>Transitions a user to a new status.</summary>
    [HttpPut("status")]
    public async Task<IActionResult> UpdateStatus(
        Guid userId, [FromBody] UpdateUserStatusRequest request, CancellationToken ct)
    {
        try
        {
            User user = await _lifecycleService.TransitionStatusAsync(userId, request.Status, ct);

            return Ok(new
            {
                user_id = user.Id,
                status = user.Status.ToString(),
                is_active = user.IsActive
            });
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("Cannot transition"))
        {
            return BadRequest(ProblemDetailsFor(400, ex.Message));
        }
    }

    /// <summary>Forces a password reset for a user (revokes all sessions).</summary>
    [HttpPost("force-password-reset")]
    public async Task<IActionResult> ForcePasswordReset(Guid userId, CancellationToken ct)
    {
        try
        {
            await _lifecycleService.ForcePasswordResetAsync(userId, ct);
            return Ok(new { message = "Password reset initiated. All sessions have been revoked." });
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    // ── Metadata (3.37) ───────────────────────────────────────────

    /// <summary>Gets user metadata.</summary>
    [HttpGet("metadata")]
    public async Task<IActionResult> GetMetadata(Guid userId, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        return Ok(new { user_id = userId, metadata = user.Metadata });
    }

    /// <summary>Updates user metadata (JSON blob).</summary>
    [HttpPut("metadata")]
    public async Task<IActionResult> UpdateMetadata(
        Guid userId, [FromBody] UpdateMetadataRequest request, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        user.Metadata = request.Metadata;
        await _userService.UpdateAsync(user, ct);

        return Ok(new { user_id = userId, metadata = user.Metadata });
    }

    // ── Consent Management (3.29 + 3.30) ──────────────────────────

    /// <summary>Lists consents granted by a user.</summary>
    [HttpGet("consents")]
    public async Task<IActionResult> ListConsents(Guid userId, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        IReadOnlyList<Consent> consents = await _consentService.ListUserConsentsAsync(userId, ct);

        return Ok(consents.Select(c => new
        {
            c.Id,
            c.ClientId,
            ClientName = c.Client?.ClientName,
            c.GrantedScopes,
            Scopes = c.GrantedScopes.Split(' ', StringSplitOptions.RemoveEmptyEntries),
            IsActive = c.RevokedAt == null,
            c.RevokedAt,
            c.CreatedAt,
            c.UpdatedAt
        }));
    }

    /// <summary>Revokes a specific consent and optionally revokes associated tokens.</summary>
    [HttpDelete("consents/{consentId:guid}")]
    public async Task<IActionResult> RevokeConsent(
        Guid userId,
        Guid consentId,
        [FromQuery] bool revokeTokens = true,
        CancellationToken ct = default)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        try
        {
            await _consentService.RevokeConsentByIdAsync(consentId, revokeTokens, ct);
            return NoContent();
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("not found"))
        {
            return NotFound(ProblemDetailsFor(404, ex.Message));
        }
    }

    // ── Login History (3.46) ──────────────────────────────────────

    /// <summary>Gets login history for a user.</summary>
    [HttpGet("login-history")]
    public async Task<IActionResult> GetLoginHistory(Guid userId, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        return Ok(new
        {
            user_id = userId,
            last_login_at = user.LastLoginAt,
            failed_login_count = user.FailedLoginCount,
            locked_until = user.LockedUntil
        });
    }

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

/// <summary>Request DTO for updating user status.</summary>
public sealed record UpdateUserStatusRequest
{
    public UserStatus Status { get; init; }
}

/// <summary>Request DTO for updating user metadata.</summary>
public sealed record UpdateMetadataRequest
{
    public string? Metadata { get; init; }
}
