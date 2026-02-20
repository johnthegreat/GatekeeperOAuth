using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Admin API for managing user sessions.
/// </summary>
[ApiController]
[Route("api/v1/users/{userId:guid}/sessions")]
public sealed class AdminUserSessionsController : ControllerBase
{
    private readonly ISessionManagementService _sessionManagement;
    private readonly IUserService _userService;

    public AdminUserSessionsController(
        ISessionManagementService sessionManagement,
        IUserService userService)
    {
        _sessionManagement = sessionManagement;
        _userService = userService;
    }

    /// <summary>Lists active sessions for a user.</summary>
    [HttpGet]
    public async Task<IActionResult> List(Guid userId, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        IReadOnlyList<Session> sessions = await _sessionManagement.ListUserSessionsAsync(userId, ct);
        return Ok(sessions.Select(MapToResponse));
    }

    /// <summary>Revokes a single session for a user.</summary>
    [HttpDelete("{sessionId:guid}")]
    public async Task<IActionResult> Revoke(Guid userId, Guid sessionId, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        Session? session = await _sessionManagement.GetSessionAsync(sessionId, ct);
        if (session is null || session.UserId != userId)
            return NotFound(ProblemDetailsFor(404, "Session not found."));

        await _sessionManagement.RevokeSessionAsync(sessionId, ct);
        return NoContent();
    }

    /// <summary>Revokes all sessions for a user.</summary>
    [HttpDelete]
    public async Task<IActionResult> RevokeAll(Guid userId, CancellationToken ct)
    {
        User? user = await _userService.FindByIdAsync(userId, ct);
        if (user is null)
            return NotFound(ProblemDetailsFor(404, "User not found."));

        await _sessionManagement.RevokeAllUserSessionsAsync(userId, ct);
        return NoContent();
    }

    private static object MapToResponse(Session s) => new
    {
        s.Id,
        s.UserId,
        ip_address = s.IpAddress,
        user_agent = s.UserAgent,
        device_fingerprint = s.DeviceFingerprint,
        is_persistent = s.IsPersistent,
        is_active = s.IsActive,
        expires_at = s.ExpiresAt,
        last_activity_at = s.LastActivityAt,
        created_at = s.CreatedAt
    };

    private static object ProblemDetailsFor(int status, string detail) => new
    {
        type = $"https://httpstatuses.com/{status}",
        title = status == 404 ? "Not Found" : "Error",
        status,
        detail
    };
}
