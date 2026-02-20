using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Infrastructure.Persistence;
using Gatekeeper.Server.Attributes;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Endpoints for SMS OTP dispatch and verification.
/// Rate limited: 3 send requests per hour per phone number.
/// </summary>
[FeatureGate(FeatureGateKeys.AuthSmsOtp)]
[ApiController]
[Route("api/v1/auth/sms-otp")]
public sealed class SmsOtpController : ControllerBase
{
    // ── Inner request DTOs ─────────────────────────────────────

    /// <summary>Request body for the send-OTP endpoint.</summary>
    public sealed record SendOtpRequest(string PhoneNumber);

    /// <summary>Request body for the verify-OTP endpoint.</summary>
    public sealed record VerifyOtpRequest(string PhoneNumber, string Code);

    // ── Dependencies ───────────────────────────────────────────

    private readonly ISmsOtpService _smsOtpService;
    private readonly ISessionStore _sessionStore;
    private readonly IRateLimitStore _rateLimitStore;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<SmsOtpController> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="SmsOtpController"/>.
    /// </summary>
    public SmsOtpController(
        ISmsOtpService smsOtpService,
        ISessionStore sessionStore,
        IRateLimitStore rateLimitStore,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        GatekeeperDbContext db,
        ILogger<SmsOtpController> logger)
    {
        _smsOtpService = smsOtpService;
        _sessionStore = sessionStore;
        _rateLimitStore = rateLimitStore;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _db = db;
        _logger = logger;
    }

    // ── Endpoints ──────────────────────────────────────────────

    /// <summary>
    /// POST /api/v1/auth/sms-otp/send
    /// Sends a 6-digit OTP to the specified phone number.
    /// Requires an active session token in the X-Session-Token header.
    /// Rate limited to 3 sends per hour per phone number.
    /// </summary>
    [HttpPost("send")]
    public async Task<IActionResult> Send(
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        [FromBody] SendOtpRequest request,
        CancellationToken ct)
    {
        // TODO:HOOK:PRE_SMS_OTP_SEND_ENDPOINT — Phase 5: Custom send gate (e.g., carrier verification, block-list)

        if (string.IsNullOrWhiteSpace(sessionToken))
        {
            return Unauthorized(new
            {
                error = "invalid_session",
                error_description = "X-Session-Token header is required."
            });
        }

        if (string.IsNullOrWhiteSpace(request.PhoneNumber))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "phone_number is required."
            });
        }

        // Validate session
        string sessionHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));

        Core.Models.Session? session = await _sessionStore.GetAsync(sessionHash, ct);

        if (session is null || !session.IsActive || session.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return Unauthorized(new
            {
                error = "invalid_session",
                error_description = "Invalid or expired session token."
            });
        }

        // Rate limit: 3 sends per hour per phone number
        string rateLimitKey = $"sms_otp_send:{request.PhoneNumber}";
        bool isLimited = await _rateLimitStore.IsRateLimitedAsync(
            rateLimitKey, maxRequests: 3, window: TimeSpan.FromHours(1), ct);

        if (isLimited)
        {
            _logger.LogWarning(
                "SMS OTP send rate limit exceeded for {PhoneNumber}",
                request.PhoneNumber);

            return StatusCode(StatusCodes.Status429TooManyRequests, new
            {
                error = "rate_limit_exceeded",
                error_description = "Too many OTP send requests. Please wait before requesting a new code."
            });
        }

        await _rateLimitStore.IncrementAsync(rateLimitKey, TimeSpan.FromHours(1), ct);

        // TODO:HOOK:PRE_SMS_OTP_SEND — Phase 5: Pre-send domain hook (fraud scoring, block-list check)

        bool sent = await _smsOtpService.SendOtpAsync(session.UserId, request.PhoneNumber, ct);

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.SmsOtpSent,
            tenantId,
            ActorType.User,
            session.UserId.ToString(),
            "PhoneNumber",
            request.PhoneNumber,
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["phone_number"] = request.PhoneNumber,
                ["success"] = sent
            }), ct);

        if (!sent)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new
            {
                error = "sms_delivery_failed",
                error_description = "Unable to send SMS at this time. Please try again later."
            });
        }

        // TODO:HOOK:POST_SMS_OTP_SEND_ENDPOINT — Phase 5: Post-send hook (analytics, throttle telemetry)

        return Ok(new
        {
            message = "OTP sent successfully.",
            expires_in_seconds = 600 // 10 minutes
        });
    }

    /// <summary>
    /// POST /api/v1/auth/sms-otp/verify
    /// Verifies a 6-digit OTP for the given phone number.
    /// Returns the user ID on success. Max 3 attempts per OTP; 10-minute TTL enforced by the service layer.
    /// </summary>
    [HttpPost("verify")]
    public async Task<IActionResult> Verify(
        [FromBody] VerifyOtpRequest request,
        CancellationToken ct)
    {
        // TODO:HOOK:PRE_SMS_OTP_VERIFY_ENDPOINT — Phase 5: Custom pre-verification hook

        if (string.IsNullOrWhiteSpace(request.PhoneNumber) || string.IsNullOrWhiteSpace(request.Code))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "phone_number and code are required."
            });
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        Guid? userId = await _smsOtpService.VerifyOtpAsync(request.PhoneNumber, request.Code, ct);

        if (userId is null)
        {
            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.SmsOtpVerificationFailed,
                tenantId,
                ActorType.User,
                null,
                "PhoneNumber",
                request.PhoneNumber,
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object>
                {
                    ["phone_number"] = request.PhoneNumber
                }), ct);

            // Deliberately vague error to prevent enumeration
            return BadRequest(new
            {
                error = "invalid_otp",
                error_description = "The code is invalid, expired, or the maximum number of attempts has been exceeded."
            });
        }

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.SmsOtpVerified,
            tenantId,
            ActorType.User,
            userId.Value.ToString(),
            "PhoneNumber",
            request.PhoneNumber,
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["phone_number"] = request.PhoneNumber,
                ["user_id"] = userId.Value.ToString()
            }), ct);

        _logger.LogInformation(
            "SMS OTP verified for user {UserId} on {PhoneNumber}",
            userId.Value,
            request.PhoneNumber);

        // TODO:HOOK:POST_SMS_OTP_VERIFY_ENDPOINT — Phase 5: Post-verification hook (grant step-up token, trigger next auth step)

        return Ok(new
        {
            verified = true,
            user_id = userId.Value
        });
    }
}
