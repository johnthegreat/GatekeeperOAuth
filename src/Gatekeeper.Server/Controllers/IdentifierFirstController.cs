using System.Diagnostics;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Identifier-first login flow: resolves an email/username to a set of available
/// authentication methods without revealing whether an account exists.
/// </summary>
[ApiController]
[Route("api/v1/auth")]
public sealed class IdentifierFirstController : ControllerBase
{
    // ── Timing normalization ───────────────────────────────────
    // Minimum response time in ms to prevent timing-based enumeration.
    private const int MinimumResponseMs = 150;

    // ── Default methods returned when no user is found ─────────
    // Deliberately plausible so callers cannot distinguish found vs. not-found.
    private static readonly IReadOnlyList<string> DefaultAuthMethods =
        new[] { "password" };

    // ── Request / Response DTOs ────────────────────────────────

    /// <summary>Request body for the identifier-first lookup endpoint.</summary>
    public sealed record IdentifyRequest(string Identifier, string? LoginHint);

    /// <summary>Response body for the identifier-first lookup endpoint.</summary>
    public sealed record IdentifyResponse(IReadOnlyList<string> Methods, string? LoginHint);

    // ── Dependencies ───────────────────────────────────────────

    private readonly IUserService _userService;
    private readonly IWebAuthnService _webAuthnService;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<IdentifierFirstController> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="IdentifierFirstController"/>.
    /// </summary>
    public IdentifierFirstController(
        IUserService userService,
        IWebAuthnService webAuthnService,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        GatekeeperDbContext db,
        ILogger<IdentifierFirstController> logger)
    {
        _userService = userService;
        _webAuthnService = webAuthnService;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _db = db;
        _logger = logger;
    }

    // ── Endpoints ──────────────────────────────────────────────

    /// <summary>
    /// POST /api/v1/auth/identify
    /// Resolves an email address or username to the set of authentication methods
    /// configured for that account.
    ///
    /// ENUMERATION PROTECTION: Always returns the same response shape and enforces
    /// a minimum response time whether or not the user exists. A missing user
    /// receives a plausible default method list.
    ///
    /// Optionally accepts a <c>login_hint</c> for OAuth authorize flow passthrough.
    /// </summary>
    [HttpPost("identify")]
    public async Task<IActionResult> Identify(
        [FromBody] IdentifyRequest request,
        CancellationToken ct)
    {
        // TODO:HOOK:PRE_IDENTIFIER_LOOKUP — Phase 5: Custom pre-lookup hook (block-list, tenant restriction)

        Stopwatch stopwatch = Stopwatch.StartNew();

        if (string.IsNullOrWhiteSpace(request.Identifier))
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = "identifier is required."
            });
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // Attempt to resolve the identifier as both an email address and a username
        // in parallel to minimize added latency.
        Task<User?> byEmailTask = _userService.FindByEmailAsync(request.Identifier, ct);
        Task<User?> byUsernameTask = _userService.FindByUsernameAsync(request.Identifier, ct);

        await Task.WhenAll(byEmailTask, byUsernameTask);

        User? user = byEmailTask.Result ?? byUsernameTask.Result;

        IReadOnlyList<string> authMethods;
        bool userFound = user is not null;

        if (user is not null)
        {
            authMethods = await ResolveAuthMethodsAsync(user, ct);

            _logger.LogInformation(
                "Identifier lookup resolved user {UserId} with {MethodCount} auth method(s)",
                user.Id,
                authMethods.Count);
        }
        else
        {
            // Return a plausible default to avoid leaking user existence.
            authMethods = DefaultAuthMethods;

            _logger.LogInformation(
                "Identifier lookup for unknown identifier; returning default methods");
        }

        // Publish audit event regardless of outcome.
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.IdentifierLookupPerformed,
            tenantId,
            ActorType.User,
            user?.Id.ToString(),
            "Identifier",
            null, // never persist the raw identifier in the event for PII reasons
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["user_found"] = userFound,
                ["method_count"] = authMethods.Count,
                ["has_login_hint"] = request.LoginHint is not null
            }), ct);

        // Timing normalization: pad response to at least MinimumResponseMs to prevent
        // an attacker from enumerating accounts based on response latency differences
        // between the found and not-found branches.
        stopwatch.Stop();
        int elapsed = (int)stopwatch.ElapsedMilliseconds;
        if (elapsed < MinimumResponseMs)
        {
            await Task.Delay(MinimumResponseMs - elapsed, ct);
        }

        // TODO:HOOK:POST_IDENTIFIER_LOOKUP — Phase 5: Post-lookup hook (analytics, step-up trigger)

        return Ok(new IdentifyResponse(authMethods, request.LoginHint));
    }

    // ── Private helpers ────────────────────────────────────────

    /// <summary>
    /// Builds the list of authentication method identifiers available for the given user
    /// by inspecting their active credentials, WebAuthn registrations, and SMS OTP history.
    /// </summary>
    /// <param name="user">The resolved user.</param>
    /// <param name="ct">Cancellation token.</param>
    private async Task<IReadOnlyList<string>> ResolveAuthMethodsAsync(User user, CancellationToken ct)
    {
        List<string> methods = [];

        // ── Password ──────────────────────────────────────────
        bool hasPassword = await _db.UserCredentials
            .AnyAsync(c => c.UserId == user.Id
                && c.CredentialType == CredentialType.Password
                && c.IsActive, ct);

        if (hasPassword)
        {
            methods.Add("password");
        }

        // ── WebAuthn / Passkeys ───────────────────────────────
        IReadOnlyList<WebAuthnCredential> webAuthnCredentials =
            await _webAuthnService.GetCredentialsAsync(user.Id, ct);

        if (webAuthnCredentials.Count > 0)
        {
            methods.Add("webauthn");
        }

        // ── Magic link (email-based passwordless) ─────────────
        // Available to all users with a verified email address.
        if (user.EmailVerified)
        {
            methods.Add("magic_link");
            methods.Add("email_otp");
        }

        // ── SMS OTP ───────────────────────────────────────────
        // Available if the user has previously verified a phone number via SMS OTP
        // (i.e., at least one successfully verified SmsOtpCode exists for this user).
        bool hasSmsOtp = await _db.SmsOtpCodes
            .AnyAsync(c => c.UserId == user.Id && c.VerifiedAt != null, ct);

        if (hasSmsOtp)
        {
            methods.Add("sms_otp");
        }

        // Always return at least the password method as a fallback if no methods are configured,
        // to avoid revealing that an account has an incomplete credential setup.
        if (methods.Count == 0)
        {
            methods.Add("password");
        }

        return methods.AsReadOnly();
    }
}
