using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Notifications;
using Gatekeeper.Server.Attributes;
using Gatekeeper.Server.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Passwordless authentication endpoints for email magic links and email OTPs.
/// All "send" endpoints return 200 regardless of user existence (enumeration protection).
/// </summary>
[FeatureGate(FeatureGateKeys.AuthPasswordless)]
[ApiController]
[Route("api/v1/auth")]
public sealed class PasswordlessController : ControllerBase
{
    private readonly IEmailMagicLinkService _magicLinkService;
    private readonly IEmailOtpService _emailOtpService;
    private readonly IUserService _userService;
    private readonly ISessionStore _sessionStore;
    private readonly ISessionManagementService _sessionManagement;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly IEnumerable<INotificationProvider> _notificationProviders;
    private readonly IRateLimitStore _rateLimitStore;
    private readonly SecurityOptions _securityOptions;
    private readonly ServerOptions _serverOptions;
    private readonly ILogger<PasswordlessController> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="PasswordlessController"/>.
    /// </summary>
    public PasswordlessController(
        IEmailMagicLinkService magicLinkService,
        IEmailOtpService emailOtpService,
        IUserService userService,
        ISessionStore sessionStore,
        ISessionManagementService sessionManagement,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        IEnumerable<INotificationProvider> notificationProviders,
        IRateLimitStore rateLimitStore,
        IOptions<SecurityOptions> securityOptions,
        IOptions<ServerOptions> serverOptions,
        ILogger<PasswordlessController> logger)
    {
        _magicLinkService = magicLinkService;
        _emailOtpService = emailOtpService;
        _userService = userService;
        _sessionStore = sessionStore;
        _sessionManagement = sessionManagement;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _notificationProviders = notificationProviders;
        _rateLimitStore = rateLimitStore;
        _securityOptions = securityOptions.Value;
        _serverOptions = serverOptions.Value;
        _logger = logger;
    }

    // ── Request DTOs ────────────────────────────────────────────────────

    /// <summary>Request to send a magic link to an email address.</summary>
    public sealed record MagicLinkRequest(string Email);

    /// <summary>Request to verify a magic link token.</summary>
    public sealed record MagicLinkVerifyRequest(string Token);

    /// <summary>Request to send an email OTP to an email address.</summary>
    public sealed record EmailOtpSendRequest(string Email);

    /// <summary>Request to verify an email OTP code.</summary>
    public sealed record EmailOtpVerifyRequest(string Email, string Code);

    // ── Magic Link Endpoints ────────────────────────────────────────────

    /// <summary>
    /// POST /api/v1/auth/magic-link/request — sends a magic link to the specified email.
    /// Always returns 200 regardless of whether the email exists (enumeration protection).
    /// Rate limited to 3 requests per hour per email address.
    /// </summary>
    [HttpPost("magic-link/request")]
    public async Task<IActionResult> RequestMagicLink(
        [FromBody] MagicLinkRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Email))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "Email is required."
            });
        }

        // Rate limiting: 3 magic link requests per hour per email
        string rateLimitKey = $"magic_link:{request.Email.ToLowerInvariant()}";
        bool isRateLimited = await _rateLimitStore.IsRateLimitedAsync(
            rateLimitKey, 3, TimeSpan.FromHours(1), ct);

        if (isRateLimited)
        {
            return StatusCode(StatusCodes.Status429TooManyRequests, new
            {
                error = "rate_limit_exceeded",
                error_description = "Too many magic link requests. Please try again later."
            });
        }

        await _rateLimitStore.IncrementAsync(rateLimitKey, TimeSpan.FromHours(1), ct);

        // TODO:HOOK:PRE_MAGIC_LINK_SEND — Phase 5: Pre-magic-link-send validation hook

        User? user = await _userService.FindByEmailAsync(request.Email, ct);

        if (user is not null && user.Status == UserStatus.Active)
        {
            string token = await _magicLinkService.CreateMagicLinkTokenAsync(user.Id, request.Email, ct);

            // Send magic link email
            string magicLinkUrl = $"{_serverOptions.Issuer.TrimEnd('/')}/api/v1/auth/magic-link/verify?token={token}";
            INotificationProvider? emailProvider = _notificationProviders
                .FirstOrDefault(p => p.Channel == "email");

            if (emailProvider is not null)
            {
                var (subject, body) = EmailTemplates.MagicLinkEmail(
                    user.DisplayName ?? user.Username, magicLinkUrl);
                try
                {
                    await emailProvider.SendAsync(request.Email, subject, body, ct);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to send magic link email to {Email}", request.Email);
                }
            }

            // Publish event
            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.MagicLinkRequested,
                tenantId,
                ActorType.User,
                user.Id.ToString(),
                "User",
                user.Id.ToString(),
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object> { ["email"] = request.Email }), ct);
        }
        else
        {
            // Perform dummy delay to maintain constant timing (enumeration protection)
            await Task.Delay(100, ct);
        }

        // Always return 200 — enumeration protection
        return Ok(new { message = "If an account exists with that email, a magic link has been sent." });
    }

    /// <summary>
    /// POST /api/v1/auth/magic-link/verify — verifies a magic link token and creates a session.
    /// </summary>
    [HttpPost("magic-link/verify")]
    public async Task<IActionResult> VerifyMagicLink(
        [FromBody] MagicLinkVerifyRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Token))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "Token is required."
            });
        }

        // TODO:HOOK:PRE_MAGIC_LINK_VERIFY — Phase 5: Pre-magic-link-verify validation hook

        Guid? userId = await _magicLinkService.VerifyMagicLinkTokenAsync(request.Token, ct);
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        if (userId is null)
        {
            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.MagicLinkVerificationFailed,
                tenantId,
                ActorType.System,
                null,
                "MagicLinkToken",
                null,
                DateTimeOffset.UtcNow,
                null,
                null), ct);

            return Unauthorized(new
            {
                error = "invalid_token",
                error_description = "Magic link is invalid, expired, or already used."
            });
        }

        User? user = await _userService.FindByIdAsync(userId.Value, ct);

        if (user is null || user.Status != UserStatus.Active)
        {
            return Unauthorized(new
            {
                error = "account_inactive",
                error_description = "Account is not active."
            });
        }

        // Create session
        string sessionToken = await CreateSessionAsync(user, ct);

        // Issue SSO cookie
        SetSsoCookie(sessionToken);

        // Record login success
        await _userService.RecordLoginSuccessAsync(user.Id, ct);

        // TODO:HOOK:POST_MAGIC_LINK_VERIFY — Phase 5: Post-magic-link-verify action hook

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.MagicLinkVerified,
            tenantId,
            ActorType.User,
            user.Id.ToString(),
            "User",
            user.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object> { ["auth_method"] = "magic_link" }), ct);

        return Ok(new
        {
            session_token = sessionToken,
            user_id = user.Id,
            expires_at = DateTimeOffset.UtcNow.AddHours(_securityOptions.SessionLifetimeHours)
        });
    }

    // ── Email OTP Endpoints ─────────────────────────────────────────────

    /// <summary>
    /// POST /api/v1/auth/email-otp/send — sends a 6-digit OTP to the specified email.
    /// Always returns 200 regardless of whether the email exists (enumeration protection).
    /// Rate limited to 5 requests per hour per email address.
    /// </summary>
    [HttpPost("email-otp/send")]
    public async Task<IActionResult> SendEmailOtp(
        [FromBody] EmailOtpSendRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Email))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "Email is required."
            });
        }

        // Rate limiting: 5 OTP requests per hour per email
        string rateLimitKey = $"email_otp:{request.Email.ToLowerInvariant()}";
        bool isRateLimited = await _rateLimitStore.IsRateLimitedAsync(
            rateLimitKey, 5, TimeSpan.FromHours(1), ct);

        if (isRateLimited)
        {
            return StatusCode(StatusCodes.Status429TooManyRequests, new
            {
                error = "rate_limit_exceeded",
                error_description = "Too many OTP requests. Please try again later."
            });
        }

        await _rateLimitStore.IncrementAsync(rateLimitKey, TimeSpan.FromHours(1), ct);

        // TODO:HOOK:PRE_EMAIL_OTP_SEND — Phase 5: Pre-email-OTP-send validation hook

        User? user = await _userService.FindByEmailAsync(request.Email, ct);

        if (user is not null && user.Status == UserStatus.Active)
        {
            string code = await _emailOtpService.GenerateOtpAsync(user.Id, request.Email, ct);

            // Send OTP email
            INotificationProvider? emailProvider = _notificationProviders
                .FirstOrDefault(p => p.Channel == "email");

            if (emailProvider is not null)
            {
                var (subject, body) = EmailTemplates.EmailOtpEmail(
                    user.DisplayName ?? user.Username, code);
                try
                {
                    await emailProvider.SendAsync(request.Email, subject, body, ct);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to send email OTP to {Email}", request.Email);
                }
            }

            // Publish event
            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;
            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.EmailOtpSent,
                tenantId,
                ActorType.User,
                user.Id.ToString(),
                "User",
                user.Id.ToString(),
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object> { ["email"] = request.Email }), ct);
        }
        else
        {
            // Perform dummy delay to maintain constant timing (enumeration protection)
            await Task.Delay(100, ct);
        }

        // Always return 200 — enumeration protection
        return Ok(new { message = "If an account exists with that email, a verification code has been sent." });
    }

    /// <summary>
    /// POST /api/v1/auth/email-otp/verify — verifies an email OTP code and creates a session.
    /// Maximum 3 attempts per code before invalidation.
    /// </summary>
    [HttpPost("email-otp/verify")]
    public async Task<IActionResult> VerifyEmailOtp(
        [FromBody] EmailOtpVerifyRequest request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Email) || string.IsNullOrWhiteSpace(request.Code))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "Email and code are required."
            });
        }

        // TODO:HOOK:PRE_EMAIL_OTP_VERIFY — Phase 5: Pre-email-OTP-verify validation hook

        Guid? userId = await _emailOtpService.VerifyOtpAsync(request.Email, request.Code, ct);
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        if (userId is null)
        {
            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.EmailOtpVerificationFailed,
                tenantId,
                ActorType.System,
                null,
                "EmailOtpCode",
                null,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object> { ["email"] = request.Email }), ct);

            return Unauthorized(new
            {
                error = "invalid_code",
                error_description = "Verification code is invalid, expired, or max attempts exceeded."
            });
        }

        User? user = await _userService.FindByIdAsync(userId.Value, ct);

        if (user is null || user.Status != UserStatus.Active)
        {
            return Unauthorized(new
            {
                error = "account_inactive",
                error_description = "Account is not active."
            });
        }

        // Create session
        string sessionToken = await CreateSessionAsync(user, ct);

        // Issue SSO cookie
        SetSsoCookie(sessionToken);

        // Record login success
        await _userService.RecordLoginSuccessAsync(user.Id, ct);

        // TODO:HOOK:POST_EMAIL_OTP_VERIFY — Phase 5: Post-email-OTP-verify action hook

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.EmailOtpVerified,
            tenantId,
            ActorType.User,
            user.Id.ToString(),
            "User",
            user.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object> { ["email"] = request.Email, ["auth_method"] = "email_otp" }), ct);

        return Ok(new
        {
            session_token = sessionToken,
            user_id = user.Id,
            expires_at = DateTimeOffset.UtcNow.AddHours(_securityOptions.SessionLifetimeHours)
        });
    }

    // ── Private helpers ─────────────────────────────────────────────────

    /// <summary>
    /// Creates a new authenticated session for the user.
    /// </summary>
    private async Task<string> CreateSessionAsync(User user, CancellationToken ct)
    {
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
            ExpiresAt = DateTimeOffset.UtcNow.AddHours(_securityOptions.SessionLifetimeHours),
            SlidingExpirationMinutes = _securityOptions.SlidingExpirationMinutes > 0
                ? _securityOptions.SlidingExpirationMinutes
                : null
        };

        await _sessionStore.CreateAsync(session, ct);

        // Enforce concurrent session limit (evicts oldest sessions if exceeded)
        if (_securityOptions.MaxConcurrentSessions > 0)
        {
            await _sessionManagement.EnforceConcurrentSessionLimitAsync(
                user.Id, _securityOptions.MaxConcurrentSessions, ct);
        }

        return sessionToken;
    }

    /// <summary>
    /// Sets the SSO cookie for cross-client session sharing.
    /// </summary>
    private void SetSsoCookie(string sessionToken)
    {
        Response.Cookies.Append(AuthorizeController.SsoCookieName, sessionToken, new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
            Path = "/connect",
            IsEssential = true
        });
    }
}
