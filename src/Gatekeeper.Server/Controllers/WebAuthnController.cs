using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Attributes;
using Gatekeeper.Server.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// WebAuthn/FIDO2 endpoints for passkey and security key registration and authentication.
/// Provides a complete WebAuthn ceremony flow under /api/v1/auth/webauthn/.
/// </summary>
[FeatureGate(FeatureGateKeys.AuthWebAuthn)]
[ApiController]
[Route("api/v1/auth/webauthn")]
public sealed class WebAuthnController : ControllerBase
{
    private readonly IWebAuthnService _webAuthnService;
    private readonly IEventPublisher _eventPublisher;
    private readonly ISessionStore _sessionStore;
    private readonly ISessionManagementService _sessionManagement;
    private readonly ITenantProvider _tenantProvider;
    private readonly IUserService _userService;
    private readonly SecurityOptions _securityOptions;
    private readonly ILogger<WebAuthnController> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="WebAuthnController"/> class.
    /// </summary>
    public WebAuthnController(
        IWebAuthnService webAuthnService,
        IEventPublisher eventPublisher,
        ISessionStore sessionStore,
        ISessionManagementService sessionManagement,
        ITenantProvider tenantProvider,
        IUserService userService,
        IOptions<SecurityOptions> securityOptions,
        ILogger<WebAuthnController> logger)
    {
        _webAuthnService = webAuthnService;
        _eventPublisher = eventPublisher;
        _sessionStore = sessionStore;
        _sessionManagement = sessionManagement;
        _tenantProvider = tenantProvider;
        _userService = userService;
        _securityOptions = securityOptions.Value;
        _logger = logger;
    }

    // ── Registration Endpoints ───────────────────────────────────────

    /// <summary>
    /// POST /api/v1/auth/webauthn/register/begin — begins a WebAuthn credential registration ceremony.
    /// Requires a valid session (X-Session-Token header).
    /// Returns attestation options JSON for the browser to pass to <c>navigator.credentials.create()</c>.
    /// </summary>
    [HttpPost("register/begin")]
    public async Task<IActionResult> RegisterBegin(
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        [FromBody] WebAuthnRegisterBeginRequest? request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionToken))
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Session token is required." });
        }

        Session? session = await ValidateSessionAsync(sessionToken, ct);
        if (session is null)
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Invalid or expired session." });
        }

        User? user = await _userService.FindByIdAsync(session.UserId, ct);
        if (user is null)
        {
            return NotFound(new { error = "user_not_found", error_description = "User not found." });
        }

        try
        {
            WebAuthnRegistrationOptions options = await _webAuthnService.BeginRegistrationAsync(
                user.Id,
                user.Username,
                user.DisplayName ?? user.Username,
                ct);

            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.WebAuthnRegistrationStarted,
                tenantId,
                ActorType.User,
                user.Id.ToString(),
                "WebAuthnCredential",
                null,
                DateTimeOffset.UtcNow,
                null,
                null), ct);

            return Ok(new
            {
                session_id = options.SessionId,
                options = options.OptionsJson
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "WebAuthn registration begin failed for user {UserId}", session.UserId);

            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.WebAuthnRegistrationFailed,
                tenantId,
                ActorType.User,
                session.UserId.ToString(),
                "WebAuthnCredential",
                null,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object> { ["reason"] = "begin_failed" }), ct);

            return BadRequest(new
            {
                error = "webauthn_error",
                error_description = "Failed to start WebAuthn registration."
            });
        }
    }

    /// <summary>
    /// POST /api/v1/auth/webauthn/register/complete — completes a WebAuthn credential registration ceremony.
    /// Requires a valid session (X-Session-Token header).
    /// Returns the newly registered credential information.
    /// </summary>
    [HttpPost("register/complete")]
    public async Task<IActionResult> RegisterComplete(
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        [FromBody] WebAuthnRegisterCompleteRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionToken))
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Session token is required." });
        }

        Session? session = await ValidateSessionAsync(sessionToken, ct);
        if (session is null)
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Invalid or expired session." });
        }

        if (string.IsNullOrWhiteSpace(request.SessionId) || string.IsNullOrWhiteSpace(request.AttestationResponse))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "session_id and attestation_response are required."
            });
        }

        try
        {
            WebAuthnCredential credential = await _webAuthnService.CompleteRegistrationAsync(
                session.UserId,
                request.SessionId,
                request.AttestationResponse,
                request.FriendlyName,
                ct);

            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.WebAuthnCredentialRegistered,
                tenantId,
                ActorType.User,
                session.UserId.ToString(),
                "WebAuthnCredential",
                credential.Id.ToString(),
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object>
                {
                    ["credential_id"] = credential.Id.ToString(),
                    ["is_discoverable"] = credential.IsDiscoverable,
                    ["friendly_name"] = credential.FriendlyName ?? string.Empty
                }), ct);

            return StatusCode(StatusCodes.Status201Created, new
            {
                credential_id = credential.Id,
                friendly_name = credential.FriendlyName,
                is_discoverable = credential.IsDiscoverable,
                is_backup_eligible = credential.IsBackupEligible,
                is_backed_up = credential.IsBackedUp,
                created_at = credential.CreatedAt
            });
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "WebAuthn registration completion failed for user {UserId}", session.UserId);

            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.WebAuthnRegistrationFailed,
                tenantId,
                ActorType.User,
                session.UserId.ToString(),
                "WebAuthnCredential",
                null,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object> { ["reason"] = ex.Message }), ct);

            return BadRequest(new
            {
                error = "webauthn_error",
                error_description = ex.Message
            });
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or FormatException or ArgumentException)
        {
            _logger.LogWarning(ex, "WebAuthn registration completion received invalid attestation data for user {UserId}", session.UserId);

            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.WebAuthnRegistrationFailed,
                tenantId,
                ActorType.User,
                session.UserId.ToString(),
                "WebAuthnCredential",
                null,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object> { ["reason"] = "invalid_attestation_data" }), ct);

            return BadRequest(new
            {
                error = "webauthn_error",
                error_description = "Invalid attestation response data."
            });
        }
    }

    // ── Authentication Endpoints ─────────────────────────────────────

    /// <summary>
    /// POST /api/v1/auth/webauthn/authenticate/begin — begins a WebAuthn authentication ceremony.
    /// Public endpoint. If <c>user_id</c> is provided, the ceremony is scoped to that user's credentials;
    /// otherwise a discoverable (passkey) flow is initiated.
    /// </summary>
    [HttpPost("authenticate/begin")]
    public async Task<IActionResult> AuthenticateBegin(
        [FromBody] WebAuthnAuthenticateBeginRequest? request,
        CancellationToken ct)
    {
        try
        {
            Guid? userId = request?.UserId;

            WebAuthnAuthenticationOptions options = await _webAuthnService.BeginAuthenticationAsync(userId, ct);

            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.WebAuthnAuthenticationStarted,
                tenantId,
                ActorType.System,
                userId?.ToString(),
                "WebAuthnCredential",
                null,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object>
                {
                    ["flow"] = userId.HasValue ? "targeted" : "discoverable"
                }), ct);

            return Ok(new
            {
                session_id = options.SessionId,
                options = options.OptionsJson
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "WebAuthn authentication begin failed");

            return BadRequest(new
            {
                error = "webauthn_error",
                error_description = "Failed to start WebAuthn authentication."
            });
        }
    }

    /// <summary>
    /// POST /api/v1/auth/webauthn/authenticate/complete — completes a WebAuthn authentication ceremony.
    /// Public endpoint. On success, creates a session and returns the session token.
    /// </summary>
    [HttpPost("authenticate/complete")]
    public async Task<IActionResult> AuthenticateComplete(
        [FromBody] WebAuthnAuthenticateCompleteRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.SessionId) || string.IsNullOrWhiteSpace(request.AssertionResponse))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "session_id and assertion_response are required."
            });
        }

        try
        {
            (Guid userId, WebAuthnCredential credential) = await _webAuthnService.CompleteAuthenticationAsync(
                request.SessionId,
                request.AssertionResponse,
                ct);

            User? user = await _userService.FindByIdAsync(userId, ct);
            if (user is null || !user.IsActive)
            {
                return Unauthorized(new
                {
                    error = "account_inactive",
                    error_description = "User account is not active."
                });
            }

            // Create session for the authenticated user
            string sessionToken = await CreateSessionAsync(user, ct);

            await _userService.RecordLoginSuccessAsync(user.Id, ct);

            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.WebAuthnAuthenticationSucceeded,
                tenantId,
                ActorType.User,
                userId.ToString(),
                "WebAuthnCredential",
                credential.Id.ToString(),
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object>
                {
                    ["credential_id"] = credential.Id.ToString(),
                    ["is_discoverable"] = credential.IsDiscoverable
                }), ct);

            return Ok(new
            {
                session_token = sessionToken,
                user_id = userId,
                credential_id = credential.Id,
                expires_at = DateTimeOffset.UtcNow.AddHours(_securityOptions.SessionLifetimeHours)
            });
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "WebAuthn authentication completion failed");

            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.WebAuthnAuthenticationFailed,
                tenantId,
                ActorType.System,
                null,
                "WebAuthnCredential",
                null,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object> { ["reason"] = ex.Message }), ct);

            return Unauthorized(new
            {
                error = "webauthn_error",
                error_description = ex.Message
            });
        }
    }

    // ── Credential Management Endpoints ──────────────────────────────

    /// <summary>
    /// GET /api/v1/auth/webauthn/credentials — lists all WebAuthn credentials for the current user.
    /// Requires a valid session (X-Session-Token header).
    /// </summary>
    [HttpGet("credentials")]
    public async Task<IActionResult> ListCredentials(
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionToken))
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Session token is required." });
        }

        Session? session = await ValidateSessionAsync(sessionToken, ct);
        if (session is null)
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Invalid or expired session." });
        }

        IReadOnlyList<WebAuthnCredential> credentials =
            await _webAuthnService.GetCredentialsAsync(session.UserId, ct);

        object[] result = credentials.Select(c => new
        {
            credential_id = c.Id,
            friendly_name = c.FriendlyName,
            is_discoverable = c.IsDiscoverable,
            is_backup_eligible = c.IsBackupEligible,
            is_backed_up = c.IsBackedUp,
            created_at = c.CreatedAt,
            last_used_at = c.LastUsedAt
        }).ToArray<object>();

        return Ok(new
        {
            user_id = session.UserId,
            credentials = result
        });
    }

    /// <summary>
    /// DELETE /api/v1/auth/webauthn/credentials/{id} — deletes a WebAuthn credential.
    /// Requires a valid session (X-Session-Token header).
    /// </summary>
    [HttpDelete("credentials/{id:guid}")]
    public async Task<IActionResult> DeleteCredential(
        Guid id,
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionToken))
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Session token is required." });
        }

        Session? session = await ValidateSessionAsync(sessionToken, ct);
        if (session is null)
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Invalid or expired session." });
        }

        try
        {
            await _webAuthnService.DeleteCredentialAsync(id, session.UserId, ct);

            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.WebAuthnCredentialDeleted,
                tenantId,
                ActorType.User,
                session.UserId.ToString(),
                "WebAuthnCredential",
                id.ToString(),
                DateTimeOffset.UtcNow,
                null,
                null), ct);

            return NoContent();
        }
        catch (InvalidOperationException ex)
        {
            return NotFound(new
            {
                error = "not_found",
                error_description = ex.Message
            });
        }
    }

    /// <summary>
    /// PUT /api/v1/auth/webauthn/credentials/{id} — renames a WebAuthn credential.
    /// Requires a valid session (X-Session-Token header).
    /// </summary>
    [HttpPut("credentials/{id:guid}")]
    public async Task<IActionResult> RenameCredential(
        Guid id,
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        [FromBody] WebAuthnRenameRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionToken))
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Session token is required." });
        }

        Session? session = await ValidateSessionAsync(sessionToken, ct);
        if (session is null)
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Invalid or expired session." });
        }

        if (string.IsNullOrWhiteSpace(request.FriendlyName))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "friendly_name is required."
            });
        }

        try
        {
            await _webAuthnService.UpdateCredentialNameAsync(id, session.UserId, request.FriendlyName, ct);

            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.WebAuthnCredentialRenamed,
                tenantId,
                ActorType.User,
                session.UserId.ToString(),
                "WebAuthnCredential",
                id.ToString(),
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object> { ["friendly_name"] = request.FriendlyName }), ct);

            return Ok(new
            {
                credential_id = id,
                friendly_name = request.FriendlyName
            });
        }
        catch (InvalidOperationException ex)
        {
            return NotFound(new
            {
                error = "not_found",
                error_description = ex.Message
            });
        }
    }

    // ── Private Helpers ──────────────────────────────────────────────

    /// <summary>
    /// Validates a session token by hashing it with SHA-256 and looking it up in the session store.
    /// Returns null if the session is invalid, inactive, or expired.
    /// </summary>
    private async Task<Session?> ValidateSessionAsync(string sessionToken, CancellationToken ct)
    {
        string sessionHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));

        Session? session = await _sessionStore.GetAsync(sessionHash, ct);

        if (session is null || !session.IsActive || session.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return null;
        }

        return session;
    }

    /// <summary>
    /// Creates a new session for the authenticated user, matching the pattern from AuthController.
    /// </summary>
    private async Task<string> CreateSessionAsync(User user, CancellationToken ct)
    {
        byte[] sessionBytes = RandomNumberGenerator.GetBytes(32);
        string sessionToken = Convert.ToHexString(sessionBytes);
        string sessionHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));

        Session session = new()
        {
            Id = Guid.NewGuid(),
            TenantId = user.TenantId,
            UserId = user.Id,
            SessionToken = sessionHash,
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
            UserAgent = Request.Headers.UserAgent.FirstOrDefault(),
            IsActive = true,
            AuthenticatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddHours(_securityOptions.SessionLifetimeHours),
            SlidingExpirationMinutes = _securityOptions.SlidingExpirationMinutes > 0
                ? _securityOptions.SlidingExpirationMinutes
                : null
        };

        await _sessionStore.CreateAsync(session, ct);

        // Enforce concurrent session limit
        if (_securityOptions.MaxConcurrentSessions > 0)
        {
            await _sessionManagement.EnforceConcurrentSessionLimitAsync(
                user.Id, _securityOptions.MaxConcurrentSessions, ct);
        }

        return sessionToken;
    }

    // ── Request/Response DTOs ────────────────────────────────────────

    /// <summary>Request body for beginning WebAuthn registration.</summary>
    public sealed record WebAuthnRegisterBeginRequest(string? FriendlyName);

    /// <summary>Request body for completing WebAuthn registration.</summary>
    public sealed record WebAuthnRegisterCompleteRequest(string SessionId, string AttestationResponse, string? FriendlyName);

    /// <summary>Request body for beginning WebAuthn authentication.</summary>
    public sealed record WebAuthnAuthenticateBeginRequest(Guid? UserId);

    /// <summary>Request body for completing WebAuthn authentication.</summary>
    public sealed record WebAuthnAuthenticateCompleteRequest(string SessionId, string AssertionResponse);

    /// <summary>Request body for renaming a WebAuthn credential.</summary>
    public sealed record WebAuthnRenameRequest(string FriendlyName);
}
