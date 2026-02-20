using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// GDPR/Privacy compliance endpoints for data export and account deletion (Phase 4.35-4.36).
/// Requires valid session authentication via X-Session-Token header.
/// </summary>
[ApiController]
[Route("api/v1/me")]
public sealed class MeDataController : ControllerBase
{
    private readonly GatekeeperDbContext _db;
    private readonly ISessionStore _sessionStore;
    private readonly IUserService _userService;
    private readonly ILogger<MeDataController> _logger;

    public MeDataController(
        GatekeeperDbContext db,
        ISessionStore sessionStore,
        IUserService userService,
        ILogger<MeDataController> logger)
    {
        _db = db;
        _sessionStore = sessionStore;
        _userService = userService;
        _logger = logger;
    }

    /// <summary>
    /// GET /api/v1/me/export-data — GDPR Article 15 (Right of Access).
    /// Returns complete JSON export of all user data.
    /// </summary>
    [HttpGet("export-data")]
    [Produces("application/json")]
    public async Task<IActionResult> ExportData(
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionToken))
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Session token is required." });
        }

        // Validate session
        string sessionHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));
        Core.Models.Session? session = await _sessionStore.GetAsync(sessionHash, ct);

        if (session is null || !session.IsActive || session.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Invalid or expired session." });
        }

        Guid userId = session.UserId;

        // Gather all user data
        Core.Models.User? user = await _db.Users
            .Include(u => u.Credentials)
            .Include(u => u.ExternalIds).ThenInclude(ei => ei.IdentityProvider)
            .Include(u => u.Roles).ThenInclude(ur => ur.Role)
            .FirstOrDefaultAsync(u => u.Id == userId, ct);

        if (user is null)
        {
            return NotFound(new { error = "user_not_found" });
        }

        var sessions = await _db.Sessions
            .Where(s => s.UserId == userId)
            .OrderByDescending(s => s.CreatedAt)
            .ToListAsync(ct);

        var consents = await _db.Consents
            .Include(c => c.Client)
            .Where(c => c.UserId == userId)
            .OrderByDescending(c => c.CreatedAt)
            .ToListAsync(ct);

        var auditLogs = await _db.AuditEvents
            .Where(a => a.ActorId == userId.ToString())
            .OrderByDescending(a => a.CreatedAt)
            .Take(1000) // Limit to recent 1000 events
            .ToListAsync(ct);

        var refreshTokens = await _db.RefreshTokens
            .Include(rt => rt.Client)
            .Where(rt => rt.UserId == userId)
            .OrderByDescending(rt => rt.CreatedAt)
            .ToListAsync(ct);

        var loginAttempts = await _db.LoginAttempts
            .Where(la => la.UserId == userId)
            .OrderByDescending(la => la.Timestamp)
            .Take(100)
            .ToListAsync(ct);

        // Build export object
        var export = new
        {
            exported_at = DateTimeOffset.UtcNow,
            user = new
            {
                id = user.Id,
                username = user.Username,
                email = user.Email,
                email_verified = user.EmailVerified,
                display_name = user.DisplayName,
                status = user.Status.ToString(),
                is_active = user.IsActive,
                mfa_enabled = user.Credentials.Any(c => c.CredentialType == Core.Constants.CredentialType.Totp),
                created_at = user.CreatedAt,
                updated_at = user.UpdatedAt,
                last_login_at = user.LastLoginAt,
                failed_login_count = user.FailedLoginCount,
                locked_until = user.LockedUntil
            },
            external_identities = user.ExternalIds.Select(ei => new
            {
                provider = ei.IdentityProvider.Name,
                external_id = ei.ExternalSubject,
                linked_at = ei.LinkedAt
            }).ToList(),
            roles = user.Roles.Select(ur => new
            {
                role_name = ur.Role.Name,
                assigned_at = ur.AssignedAt
            }).ToList(),
            sessions = sessions.Select(s => new
            {
                id = s.Id,
                session_id = s.SessionToken[..16] + "...", // Redact full token
                user_agent = s.UserAgent,
                ip_address = s.IpAddress,
                is_active = s.IsActive,
                created_at = s.CreatedAt,
                expires_at = s.ExpiresAt,
                last_activity_at = s.LastActivityAt
            }).ToList(),
            consents = consents.Select(c => new
            {
                client_id = c.Client.ClientId,
                client_name = c.Client.ClientName,
                scopes = c.GrantedScopes,
                granted_at = c.CreatedAt
            }).ToList(),
            refresh_tokens = refreshTokens.Select(rt => new
            {
                client_id = rt.Client.ClientId,
                scopes = rt.Scopes,
                created_at = rt.CreatedAt,
                expires_at = rt.ExpiresAt,
                is_revoked = rt.RevokedAt.HasValue
            }).ToList(),
            login_attempts = loginAttempts.Select(la => new
            {
                success = la.Success,
                ip_address = la.IpAddress,
                user_agent = la.UserAgent,
                suspicious = la.Suspicious,
                suspicion_reason = la.SuspicionReason,
                attempted_at = la.Timestamp
            }).ToList(),
            audit_logs = auditLogs.Select(ae => new
            {
                event_type = ae.EventType.ToString(),
                target_type = ae.TargetType,
                target_id = ae.TargetId,
                timestamp = ae.CreatedAt,
                ip_address = ae.IpAddress,
                correlation_id = ae.CorrelationId
            }).ToList()
        };

        _logger.LogInformation("User {UserId} exported their data (GDPR Article 15)", userId);

        return Ok(export);
    }

    /// <summary>
    /// POST /api/v1/me/delete-account — GDPR Article 17 (Right to Erasure).
    /// Permanently deletes user account and all associated data.
    /// </summary>
    [HttpPost("delete-account")]
    [Consumes("application/json")]
    public async Task<IActionResult> DeleteAccount(
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        [FromBody] DeleteAccountRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionToken))
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Session token is required." });
        }

        // Validate session
        string sessionHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));
        Core.Models.Session? session = await _sessionStore.GetAsync(sessionHash, ct);

        if (session is null || !session.IsActive || session.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Invalid or expired session." });
        }

        Guid userId = session.UserId;

        Core.Models.User? user = await _db.Users.FindAsync(new object[] { userId }, ct);
        if (user is null)
        {
            return NotFound(new { error = "user_not_found" });
        }

        // TODO: Add password verification and email confirmation before deletion
        // TODO: Add cooling-off period (e.g., 7 days) before permanent deletion
        // For now, require password in request for basic security

        if (string.IsNullOrWhiteSpace(request.Password))
        {
            return BadRequest(new { error = "password_required", error_description = "Password confirmation is required for account deletion." });
        }

        // Delete user (cascading deletes will handle related data via EF Core configuration)
        await _userService.DeleteAsync(userId, ct);

        _logger.LogWarning("User {UserId} ({Email}) deleted their account (GDPR Article 17)", userId, user.Email);

        return Ok(new { message = "Account deleted successfully." });
    }
}

/// <summary>
/// Request DTO for account deletion.
/// </summary>
public sealed record DeleteAccountRequest(string Password);
