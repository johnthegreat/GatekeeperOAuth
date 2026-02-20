using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Self-service session management for the authenticated user.
/// </summary>
[ApiController]
[Route("api/v1/me/sessions")]
public sealed class MeSessionsController : ControllerBase
{
    private readonly ISessionManagementService _sessionManagement;
    private readonly ISessionStore _sessionStore;

    public MeSessionsController(
        ISessionManagementService sessionManagement,
        ISessionStore sessionStore)
    {
        _sessionManagement = sessionManagement;
        _sessionStore = sessionStore;
    }

    /// <summary>Lists the authenticated user's active sessions.</summary>
    [HttpGet]
    public async Task<IActionResult> List(
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        CancellationToken ct)
    {
        Session? currentSession = await ValidateSessionAsync(sessionToken, ct);
        if (currentSession is null)
            return Unauthorized(new { error = "invalid_session", error_description = "Invalid or expired session." });

        IReadOnlyList<Session> sessions = await _sessionManagement.ListUserSessionsAsync(currentSession.UserId, ct);

        return Ok(sessions.Select(s => MapToResponse(s, s.Id == currentSession.Id)));
    }

    /// <summary>Revokes all sessions except the current one.</summary>
    [HttpDelete]
    [RequirePasswordConfirmation]
    public async Task<IActionResult> RevokeOthers(
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        CancellationToken ct)
    {
        Session? currentSession = await ValidateSessionAsync(sessionToken, ct);
        if (currentSession is null)
            return Unauthorized(new { error = "invalid_session", error_description = "Invalid or expired session." });

        await _sessionManagement.RevokeOtherSessionsAsync(currentSession.UserId, currentSession.Id, ct);
        return NoContent();
    }

    /// <summary>Revokes a specific session belonging to the authenticated user.</summary>
    [HttpDelete("{sessionId:guid}")]
    public async Task<IActionResult> Revoke(
        Guid sessionId,
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        CancellationToken ct)
    {
        Session? currentSession = await ValidateSessionAsync(sessionToken, ct);
        if (currentSession is null)
            return Unauthorized(new { error = "invalid_session", error_description = "Invalid or expired session." });

        Session? target = await _sessionManagement.GetSessionAsync(sessionId, ct);
        if (target is null || target.UserId != currentSession.UserId)
            return NotFound(new { error = "not_found", error_description = "Session not found." });

        await _sessionManagement.RevokeSessionAsync(sessionId, ct);
        return NoContent();
    }

    private async Task<Session?> ValidateSessionAsync(string? sessionToken, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionToken))
            return null;

        string sessionHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));

        Session? session = await _sessionStore.GetAsync(sessionHash, ct);

        if (session is null || !session.IsActive || session.ExpiresAt <= DateTimeOffset.UtcNow)
            return null;

        return session;
    }

    private static object MapToResponse(Session s, bool isCurrent) => new
    {
        s.Id,
        ip_address = s.IpAddress,
        user_agent = s.UserAgent,
        device_fingerprint = s.DeviceFingerprint,
        is_persistent = s.IsPersistent,
        is_current = isCurrent,
        is_active = s.IsActive,
        expires_at = s.ExpiresAt,
        last_activity_at = s.LastActivityAt,
        created_at = s.CreatedAt
    };
}
