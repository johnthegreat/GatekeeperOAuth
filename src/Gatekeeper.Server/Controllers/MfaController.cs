using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Server.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// MFA endpoints for TOTP setup and verification.
/// Under /api/v1/auth/mfa/ (public, not admin-gated).
/// </summary>
[ApiController]
[Route("api/v1/auth/mfa")]
public sealed class MfaController : ControllerBase
{
    private readonly IEnumerable<IMfaProvider> _mfaProviders;
    private readonly ISessionStore _sessionStore;
    private readonly IUserService _userService;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly IMfaDeviceService _mfaDeviceService;
    private readonly SecurityOptions _securityOptions;
    private readonly ILogger<MfaController> _logger;

    public MfaController(
        IEnumerable<IMfaProvider> mfaProviders,
        ISessionStore sessionStore,
        IUserService userService,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        IMfaDeviceService mfaDeviceService,
        IOptions<SecurityOptions> securityOptions,
        ILogger<MfaController> logger)
    {
        _mfaProviders = mfaProviders;
        _sessionStore = sessionStore;
        _userService = userService;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _mfaDeviceService = mfaDeviceService;
        _securityOptions = securityOptions.Value;
        _logger = logger;
    }

    /// <summary>
    /// GET /api/v1/auth/mfa/factors — lists available MFA factors for a user.
    /// </summary>
    [HttpGet("factors")]
    public async Task<IActionResult> GetFactors(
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

        User? user = await _userService.FindByIdAsync(session.UserId, ct);
        if (user is null)
        {
            return NotFound(new { error = "user_not_found", error_description = "User not found." });
        }

        // Build list of available factors
        var factors = new List<object>();

        // Check for TOTP
        bool hasTotp = user.Credentials.Any(c =>
            c.CredentialType == CredentialType.Totp && c.IsActive);

        if (hasTotp)
        {
            factors.Add(new
            {
                type = "totp",
                display_name = "Authenticator App",
                is_primary = true, // TOTP is primary in Phase 3
                enabled = true
            });
        }

        // Future factors (Phase 4+): SMS, Email, Backup Codes, WebAuthn, etc.
        // factors.Add(new { type = "sms", display_name = "SMS", is_primary = false, enabled = hasSms });

        return Ok(new
        {
            user_id = user.Id,
            factors
        });
    }

    /// <summary>
    /// POST /api/v1/auth/mfa/setup — initiate MFA setup (requires valid session).
    /// </summary>
    [HttpPost("setup")]
    public async Task<IActionResult> Setup(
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

        IMfaProvider? totpProvider = _mfaProviders.FirstOrDefault(p => p.ProviderType == "totp");
        if (totpProvider is null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new
            {
                error = "mfa_unavailable",
                error_description = "TOTP provider is not configured."
            });
        }

        try
        {
            MfaSetupResult result = await totpProvider.SetupAsync(session.UserId, ct);

            if (!result.Success)
            {
                return BadRequest(new { error = "mfa_setup_failed", error_description = result.Error });
            }

            return Ok(new
            {
                secret = result.Secret,
                qr_uri = result.QrCodeUri,
                backup_codes = result.BackupCodes
            });
        }
        catch (Exception ex)
        {
            // Fail-secure: MFA provider exception = failure
            _logger.LogError(ex, "MFA setup failed for user {UserId}", session.UserId);
            return StatusCode(StatusCodes.Status500InternalServerError, new
            {
                error = "mfa_setup_failed",
                error_description = "MFA setup failed."
            });
        }
    }

    /// <summary>
    /// POST /api/v1/auth/mfa/confirm-setup — verify initial TOTP code to activate MFA.
    /// </summary>
    [HttpPost("confirm-setup")]
    public async Task<IActionResult> ConfirmSetup(
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        [FromBody] MfaConfirmSetupRequest request,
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

        IMfaProvider? totpProvider = _mfaProviders.FirstOrDefault(p => p.ProviderType == "totp");
        if (totpProvider is null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable);
        }

        try
        {
            bool verified = await totpProvider.VerifyAsync(session.UserId, request.Code, ct);

            if (!verified)
            {
                return BadRequest(new { error = "invalid_code", error_description = "TOTP code verification failed." });
            }

            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.MfaChallengeCompleted,
                tenantId,
                ActorType.User,
                session.UserId.ToString(),
                "Mfa",
                null,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object> { ["action"] = "setup_confirmed" }), ct);

            return Ok(new { message = "MFA has been enabled successfully." });
        }
        catch (Exception ex)
        {
            // Fail-secure
            _logger.LogError(ex, "MFA confirm-setup failed for user {UserId}", session.UserId);
            return StatusCode(StatusCodes.Status500InternalServerError, new
            {
                error = "mfa_verification_failed",
                error_description = "MFA verification failed."
            });
        }
    }

    /// <summary>
    /// POST /api/v1/auth/mfa/verify — completes login MFA challenge.
    /// </summary>
    [HttpPost("verify")]
    public async Task<IActionResult> Verify(
        [FromBody] MfaVerifyRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.MfaToken) || string.IsNullOrWhiteSpace(request.Code))
        {
            return BadRequest(new { error = "invalid_request", error_description = "mfa_token and code are required." });
        }

        // Validate MFA session
        string mfaSessionHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(request.MfaToken)));

        Session? mfaSession = await _sessionStore.GetAsync(mfaSessionHash, ct);
        if (mfaSession is null || !mfaSession.IsActive || mfaSession.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return Unauthorized(new
            {
                error = "invalid_mfa_token",
                error_description = "MFA challenge token is invalid or expired."
            });
        }

        IMfaProvider? totpProvider = _mfaProviders.FirstOrDefault(p => p.ProviderType == "totp");
        if (totpProvider is null)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable);
        }

        try
        {
            bool verified = await totpProvider.VerifyAsync(mfaSession.UserId, request.Code, ct);

            if (!verified)
            {
                await _eventPublisher.PublishAsync(new DomainEvent(
                    Guid.NewGuid(),
                    EventType.MfaChallengeFailed,
                    mfaSession.TenantId,
                    ActorType.User,
                    mfaSession.UserId.ToString(),
                    "Mfa",
                    null,
                    DateTimeOffset.UtcNow,
                    null,
                    null), ct);

                return Unauthorized(new
                {
                    error = "invalid_code",
                    error_description = "MFA verification failed."
                });
            }
        }
        catch (Exception ex)
        {
            // Fail-secure: MFA provider exception = login failure
            _logger.LogError(ex, "MFA verification failed for user {UserId}", mfaSession.UserId);
            return StatusCode(StatusCodes.Status500InternalServerError, new
            {
                error = "mfa_verification_failed",
                error_description = "MFA verification failed."
            });
        }

        // Remember device if requested
        if (request.RememberDevice)
        {
            string? ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
            string? userAgent = Request.Headers.UserAgent.FirstOrDefault();
            string deviceFingerprint = GenerateDeviceFingerprint(ipAddress, userAgent);

            await _mfaDeviceService.RememberDeviceAsync(
                mfaSession.UserId,
                deviceFingerprint,
                userAgent,
                ipAddress,
                _securityOptions.MfaGracePeriodDays,
                ct);

            _logger.LogInformation("Remembered device for user {UserId}, expires in {Days} days",
                mfaSession.UserId, _securityOptions.MfaGracePeriodDays);
        }

        // Revoke MFA challenge session
        await _sessionStore.RevokeAsync(mfaSessionHash, ct);

        // Create real session
        User? user = await _userService.FindByIdAsync(mfaSession.UserId, ct);
        if (user is null || !user.IsActive)
        {
            return Unauthorized(new
            {
                error = "account_inactive",
                error_description = "User account is not active."
            });
        }

        // Create session
        byte[] sessionBytes = RandomNumberGenerator.GetBytes(32);
        string sessionToken = Convert.ToHexString(sessionBytes);
        string sessionHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));

        var session = new Session
        {
            Id = Guid.NewGuid(),
            TenantId = user.TenantId,
            UserId = user.Id,
            SessionToken = sessionHash,
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
            UserAgent = Request.Headers.UserAgent.FirstOrDefault(),
            IsActive = true,
            AuthenticatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddHours(24)
        };

        await _sessionStore.CreateAsync(session, ct);
        await _userService.RecordLoginSuccessAsync(user.Id, ct);

        // Issue SSO cookie for cross-client session sharing
        Response.Cookies.Append(AuthorizeController.SsoCookieName, sessionToken, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = "/connect",
            IsEssential = true
        });

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.UserLoginSucceeded,
            user.TenantId,
            ActorType.User,
            user.Id.ToString(),
            "User",
            user.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object> { ["mfa_verified"] = true }), ct);

        return Ok(new
        {
            session_token = sessionToken,
            user_id = user.Id,
            expires_at = DateTimeOffset.UtcNow.AddHours(24)
        });
    }

    private async Task<Session?> ValidateSessionAsync(string sessionToken, CancellationToken ct)
    {
        string sessionHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));

        Session? session = await _sessionStore.GetAsync(sessionHash, ct);

        if (session is null || !session.IsActive || session.ExpiresAt <= DateTimeOffset.UtcNow)
            return null;

        return session;
    }

    /// <summary>
    /// Generates a device fingerprint from IP address and user agent.
    /// In production, this would be more sophisticated (client-side JS fingerprinting).
    /// </summary>
    private static string GenerateDeviceFingerprint(string? ipAddress, string? userAgent)
    {
        string combined = $"{ipAddress ?? "unknown"}|{userAgent ?? "unknown"}";
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(combined));
        return Convert.ToHexString(hash);
    }
}
