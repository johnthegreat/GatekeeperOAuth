using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Notifications;
using Gatekeeper.Infrastructure.Persistence;
using Gatekeeper.Server.Configuration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Server.Controllers;

/// <summary>
/// Public authentication endpoints (not behind AdminApiKeyMiddleware).
/// Handles user registration, login, email verification, and password reset.
/// </summary>
[ApiController]
[Route("api/v1/auth")]
public sealed class AuthController : ControllerBase
{
    private readonly IUserService _userService;
    private readonly ISessionStore _sessionStore;
    private readonly ISessionManagementService _sessionManagement;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly IEnumerable<INotificationProvider> _notificationProviders;
    private readonly IEnumerable<IMfaProvider> _mfaProviders;
    private readonly IMfaDeviceService _mfaDeviceService;
    private readonly IAnomalyDetectionService _anomalyDetection;
    private readonly IBreachedPasswordService _breachedPasswordService;
    private readonly GatekeeperDbContext _db;
    private readonly SecurityOptions _securityOptions;
    private readonly EmailOptions _emailOptions;
    private readonly ServerOptions _serverOptions;
    private readonly ILogger<AuthController> _logger;

    public AuthController(
        IUserService userService,
        ISessionStore sessionStore,
        ISessionManagementService sessionManagement,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        IEnumerable<INotificationProvider> notificationProviders,
        IEnumerable<IMfaProvider> mfaProviders,
        IMfaDeviceService mfaDeviceService,
        IAnomalyDetectionService anomalyDetection,
        IBreachedPasswordService breachedPasswordService,
        GatekeeperDbContext db,
        IOptions<SecurityOptions> securityOptions,
        IOptions<EmailOptions> emailOptions,
        IOptions<ServerOptions> serverOptions,
        ILogger<AuthController> logger)
    {
        _userService = userService;
        _sessionStore = sessionStore;
        _sessionManagement = sessionManagement;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _notificationProviders = notificationProviders;
        _mfaProviders = mfaProviders;
        _mfaDeviceService = mfaDeviceService;
        _anomalyDetection = anomalyDetection;
        _breachedPasswordService = breachedPasswordService;
        _db = db;
        _securityOptions = securityOptions.Value;
        _emailOptions = emailOptions.Value;
        _serverOptions = serverOptions.Value;
        _logger = logger;
    }

    /// <summary>
    /// POST /api/v1/auth/register — public user registration.
    /// </summary>
    [HttpPost("register")]
    public async Task<IActionResult> Register(
        [FromBody] RegisterRequest request, CancellationToken ct)
    {
        // Validate password strength
        string? passwordError = ValidatePasswordStrength(request.Password);
        if (passwordError is not null)
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = passwordError
            });
        }

        // Check if password has been breached (Phase 4: HIBP integration)
        if (_securityOptions.CheckPasswordBreaches)
        {
            bool isBreached = await _breachedPasswordService.IsPasswordBreachedAsync(request.Password, ct);
            if (isBreached)
            {
                return BadRequest(new
                {
                    error = "weak_password",
                    error_description = "This password has been found in data breaches and cannot be used. Please choose a different password."
                });
            }
        }

        // Check username/email uniqueness — generic error for enumeration protection
        User? existingByUsername = await _userService.FindByUsernameAsync(request.Username, ct);
        User? existingByEmail = await _userService.FindByEmailAsync(request.Email, ct);

        if (existingByUsername is not null || existingByEmail is not null)
        {
            return Conflict(new
            {
                error = "registration_failed",
                error_description = "Unable to complete registration."
            });
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var user = new User
        {
            TenantId = tenantId,
            Username = request.Username,
            Email = request.Email,
            DisplayName = request.DisplayName ?? request.Username,
            Status = UserStatus.PendingVerification,
            EmailVerified = false
        };

        User created = await _userService.CreateAsync(user, request.Password, ct);

        // Override the default Active status set by UserService.CreateAsync
        created.Status = UserStatus.PendingVerification;
        created.IsActive = false;
        await _userService.UpdateAsync(created, ct);

        // Generate email verification token
        byte[] tokenBytes = RandomNumberGenerator.GetBytes(32);
        string tokenPlaintext = Convert.ToHexString(tokenBytes);
        string tokenHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(tokenPlaintext)));

        var emailToken = new EmailVerificationToken
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            UserId = created.Id,
            TokenHash = tokenHash,
            Email = request.Email,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(
                _emailOptions.VerificationTokenLifetimeMinutes),
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.EmailVerificationTokens.Add(emailToken);
        await _db.SaveChangesAsync(ct);

        // Send verification email
        string verificationUrl = $"{_serverOptions.Issuer.TrimEnd('/')}/api/v1/auth/verify-email?token={tokenPlaintext}";
        INotificationProvider? emailProvider = _notificationProviders
            .FirstOrDefault(p => p.Channel == "email");

        if (emailProvider is not null)
        {
            var (subject, body) = EmailTemplates.VerificationEmail(
                created.DisplayName ?? created.Username, verificationUrl);
            try
            {
                await emailProvider.SendAsync(request.Email, subject, body, ct);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to send verification email to {Email}", request.Email);
            }
        }

        // Publish event
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.UserRegistered,
            tenantId,
            ActorType.User,
            created.Id.ToString(),
            "User",
            created.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            null), ct);

        return StatusCode(StatusCodes.Status201Created, new
        {
            user_id = created.Id,
            username = created.Username,
            email = created.Email,
            status = created.Status.ToString()
        });
    }

    /// <summary>
    /// POST /api/v1/auth/login — user authentication.
    /// </summary>
    [HttpPost("login")]
    public async Task<IActionResult> Login(
        [FromBody] LoginRequest request, CancellationToken ct)
    {
        // Find user — constant-time-ish for enumeration protection
        User? user = await _userService.FindByUsernameAsync(request.Username, ct);

        if (user is null)
        {
            // Perform dummy hash to maintain constant timing
            await Task.Delay(100, ct);
            return Unauthorized(new
            {
                error = "invalid_credentials",
                error_description = "Invalid username or password."
            });
        }

        // Check lockout
        if (user.LockedUntil.HasValue && user.LockedUntil > DateTimeOffset.UtcNow)
        {
            return Unauthorized(new
            {
                error = "invalid_credentials",
                error_description = "Invalid username or password."
            });
        }

        // Validate password
        bool validPassword = await _userService.ValidatePasswordAsync(user.Id, request.Password, ct);
        if (!validPassword)
        {
            await _userService.RecordLoginFailureAsync(user.Id, ct);

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.UserLoginFailed,
                user.TenantId,
                ActorType.User,
                user.Id.ToString(),
                "User",
                user.Id.ToString(),
                DateTimeOffset.UtcNow,
                null,
                null), ct);

            return Unauthorized(new
            {
                error = "invalid_credentials",
                error_description = "Invalid username or password."
            });
        }

        // Check user status
        if (user.Status == UserStatus.PendingVerification)
        {
            return Unauthorized(new
            {
                error = "email_not_verified",
                error_description = "Please verify your email address before logging in."
            });
        }

        if (user.Status != UserStatus.Active)
        {
            return Unauthorized(new
            {
                error = "account_inactive",
                error_description = "Account is not active."
            });
        }

        // Run anomaly detection for account takeover prevention
        string? ipAddress = HttpContext.Connection.RemoteIpAddress?.ToString();
        string? userAgent = Request.Headers.UserAgent.FirstOrDefault();
        string deviceFingerprint = GenerateDeviceFingerprint(ipAddress, userAgent);

        AnomalyDetectionResult anomalyResult = await _anomalyDetection.RecordAndDetectAsync(
            user.Id, ipAddress, userAgent, deviceFingerprint, success: true, ct);

        if (anomalyResult.IsSuspicious)
        {
            _logger.LogWarning("Suspicious login for user {UserId}: {Reason}", user.Id, anomalyResult.Reason);

            // Handle based on configured action
            switch (anomalyResult.Action)
            {
                case SuspiciousLoginAction.Block:
                    await _eventPublisher.PublishAsync(new DomainEvent(
                        Guid.NewGuid(),
                        EventType.UserLoginFailed,
                        user.TenantId,
                        ActorType.User,
                        user.Id.ToString(),
                        "User",
                        user.Id.ToString(),
                        DateTimeOffset.UtcNow,
                        null,
                        new Dictionary<string, object> { ["reason"] = "suspicious_login_blocked" }), ct);

                    return Unauthorized(new
                    {
                        error = "suspicious_login",
                        error_description = "This login attempt was blocked due to suspicious activity."
                    });

                case SuspiciousLoginAction.Notify:
                    // Send notification email (async, don't wait)
                    _ = Task.Run(async () =>
                    {
                        INotificationProvider? emailProvider = _notificationProviders.FirstOrDefault();
                        if (emailProvider is not null && !string.IsNullOrWhiteSpace(user.Email))
                        {
                            await emailProvider.SendAsync(
                                user.Email,
                                "Security Alert: New Login Detected",
                                $"A login to your account was detected from a new location or device.\n\n" +
                                $"Time: {DateTimeOffset.UtcNow:yyyy-MM-dd HH:mm:ss} UTC\n" +
                                $"IP Address: {ipAddress}\n" +
                                $"User Agent: {userAgent}\n\n" +
                                $"If this was you, no action is needed. If not, please secure your account immediately.",
                                CancellationToken.None);
                        }
                    }, CancellationToken.None);
                    break;

                case SuspiciousLoginAction.ChallengeMfa:
                    // Force MFA challenge even if device is remembered
                    // This will be handled below by not checking device memory
                    break;
            }
        }

        // Check for active TOTP credential (MFA)
        bool hasMfa = user.Credentials.Any(c =>
            c.CredentialType == CredentialType.Totp && c.IsActive);

        // Declare sessionToken upfront to avoid scope conflicts
        string sessionToken;

        if (hasMfa)
        {
            // Check if device is remembered (MFA grace period) - skip if ChallengeMfa action
            bool skipDeviceCheck = anomalyResult.IsSuspicious &&
                anomalyResult.Action == SuspiciousLoginAction.ChallengeMfa;

            bool isDeviceRemembered = !skipDeviceCheck &&
                await _mfaDeviceService.IsDeviceRememberedAsync(
                user.Id, deviceFingerprint, ct);

            if (isDeviceRemembered)
            {
                // Device is remembered, skip MFA challenge
                _logger.LogInformation("Skipping MFA challenge for user {UserId} - device remembered", user.Id);

                // Proceed directly to session creation (same as non-MFA flow)
                sessionToken = await CreateSessionAsync(user, ct);
                SetSsoCookie(sessionToken);
                await _userService.RecordLoginSuccessAsync(user.Id, ct);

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
                    new Dictionary<string, object> { ["mfa_bypassed"] = true, ["device_remembered"] = true }), ct);

                return Ok(new
                {
                    session_token = sessionToken,
                    user_id = user.Id,
                    expires_at = DateTimeOffset.UtcNow.AddHours(_securityOptions.SessionLifetimeHours)
                });
            }

            // Device not remembered, issue MFA challenge
            byte[] mfaTokenBytes = RandomNumberGenerator.GetBytes(32);
            string mfaToken = Convert.ToHexString(mfaTokenBytes);

            // Store MFA challenge as a short-lived session
            string mfaSessionHash = Convert.ToHexString(
                SHA256.HashData(Encoding.UTF8.GetBytes(mfaToken)));

            var mfaSession = new Session
            {
                Id = Guid.NewGuid(),
                TenantId = user.TenantId,
                UserId = user.Id,
                SessionToken = mfaSessionHash,
                IpAddress = ipAddress,
                UserAgent = userAgent,
                IsActive = true,
                AuthenticatedAt = DateTimeOffset.UtcNow,
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5) // MFA challenge expires in 5 min
            };

            await _sessionStore.CreateAsync(mfaSession, ct);

            return Ok(new
            {
                requires_mfa = true,
                mfa_token = mfaToken,
                user_id = user.Id
            });
        }

        // Create session (non-MFA flow)
        sessionToken = await CreateSessionAsync(user, ct);

        // Issue SSO cookie for cross-client session sharing
        SetSsoCookie(sessionToken);

        // Record login success
        await _userService.RecordLoginSuccessAsync(user.Id, ct);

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
            null), ct);

        return Ok(new
        {
            session_token = sessionToken,
            user_id = user.Id,
            expires_at = DateTimeOffset.UtcNow.AddHours(_securityOptions.SessionLifetimeHours)
        });
    }

    /// <summary>
    /// POST /api/v1/auth/verify-email — verifies user email.
    /// </summary>
    [HttpPost("verify-email")]
    public async Task<IActionResult> VerifyEmail(
        [FromBody] VerifyEmailRequest request, CancellationToken ct)
    {
        string tokenHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(request.Token)));

        EmailVerificationToken? emailToken = await _db.EmailVerificationTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, ct);

        if (emailToken is null || emailToken.ConsumedAt.HasValue || emailToken.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return BadRequest(new
            {
                error = "invalid_token",
                error_description = "Verification token is invalid or expired."
            });
        }

        // Consume token
        emailToken.ConsumedAt = DateTimeOffset.UtcNow;

        // Activate user
        User user = emailToken.User;
        user.EmailVerified = true;
        user.Status = UserStatus.Active;
        user.IsActive = true;
        user.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.UserEmailVerified,
            user.TenantId,
            ActorType.User,
            user.Id.ToString(),
            "User",
            user.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            null), ct);

        return Ok(new { message = "Email verified successfully." });
    }

    /// <summary>
    /// POST /api/v1/auth/forgot-password — always returns 200 (enumeration protection).
    /// </summary>
    [HttpPost("forgot-password")]
    public async Task<IActionResult> ForgotPassword(
        [FromBody] PasswordResetRequest request, CancellationToken ct)
    {
        User? user = await _userService.FindByEmailAsync(request.Email, ct);

        if (user is not null)
        {
            Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

            // Generate reset token
            byte[] tokenBytes = RandomNumberGenerator.GetBytes(32);
            string tokenPlaintext = Convert.ToHexString(tokenBytes);
            string tokenHash = Convert.ToHexString(
                SHA256.HashData(Encoding.UTF8.GetBytes(tokenPlaintext)));

            var resetToken = new PasswordResetToken
            {
                Id = Guid.NewGuid(),
                TenantId = tenantId,
                UserId = user.Id,
                TokenHash = tokenHash,
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(
                    _emailOptions.PasswordResetTokenLifetimeMinutes),
                CreatedAt = DateTimeOffset.UtcNow
            };

            _db.PasswordResetTokens.Add(resetToken);
            await _db.SaveChangesAsync(ct);

            // Send reset email
            string resetUrl = $"{_serverOptions.Issuer.TrimEnd('/')}/reset-password?token={tokenPlaintext}";
            INotificationProvider? emailProvider = _notificationProviders
                .FirstOrDefault(p => p.Channel == "email");

            if (emailProvider is not null)
            {
                var (subject, body) = EmailTemplates.PasswordResetEmail(
                    user.DisplayName ?? user.Username, resetUrl);
                try
                {
                    await emailProvider.SendAsync(user.Email, subject, body, ct);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Failed to send password reset email");
                }
            }

            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.UserPasswordResetRequested,
                tenantId,
                ActorType.User,
                user.Id.ToString(),
                "User",
                user.Id.ToString(),
                DateTimeOffset.UtcNow,
                null,
                null), ct);
        }

        // Always return 200 — enumeration protection
        return Ok(new { message = "If an account exists with that email, a password reset link has been sent." });
    }

    /// <summary>
    /// POST /api/v1/auth/reset-password — complete password reset.
    /// </summary>
    [HttpPost("reset-password")]
    public async Task<IActionResult> ResetPassword(
        [FromBody] PasswordResetCompletion request, CancellationToken ct)
    {
        // Validate password strength
        string? passwordError = ValidatePasswordStrength(request.NewPassword);
        if (passwordError is not null)
        {
            return BadRequest(new
            {
                error = "invalid_request",
                error_description = passwordError
            });
        }

        // Check if password has been breached (Phase 4: HIBP integration)
        if (_securityOptions.CheckPasswordBreaches)
        {
            bool isBreached = await _breachedPasswordService.IsPasswordBreachedAsync(request.NewPassword, ct);
            if (isBreached)
            {
                return BadRequest(new
                {
                    error = "weak_password",
                    error_description = "This password has been found in data breaches and cannot be used. Please choose a different password."
                });
            }
        }

        string tokenHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(request.Token)));

        PasswordResetToken? resetToken = await _db.PasswordResetTokens
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == tokenHash, ct);

        if (resetToken is null || resetToken.ConsumedAt.HasValue || resetToken.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return BadRequest(new
            {
                error = "invalid_token",
                error_description = "Reset token is invalid or expired."
            });
        }

        // Consume token
        resetToken.ConsumedAt = DateTimeOffset.UtcNow;

        // Update password via a new credential
        User user = resetToken.User;
        UserCredential? existingCredential = await _db.UserCredentials
            .FirstOrDefaultAsync(c => c.UserId == user.Id
                && c.CredentialType == CredentialType.Password
                && c.IsActive, ct);

        if (existingCredential is not null)
        {
            existingCredential.IsActive = false;
            existingCredential.UpdatedAt = DateTimeOffset.UtcNow;
        }

        // Create user with new password through UserService would be complex,
        // so we directly create the credential using IPasswordHasher indirectly
        // via recreating the user password through the admin path.
        // For now, we'll delete and recreate — but it's cleaner to just hash directly.
        // Actually, the IUserService doesn't expose "change password", but we
        // need the IPasswordHasher. Let's use the DB directly here.
        IPasswordHasher passwordHasher = HttpContext.RequestServices.GetRequiredService<IPasswordHasher>();
        string hashedPassword = passwordHasher.HashPassword(request.NewPassword);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var newCredential = new UserCredential
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            CredentialType = CredentialType.Password,
            HashedValue = hashedPassword,
            IsActive = true,
            CreatedAt = now,
            UpdatedAt = now
        };

        _db.UserCredentials.Add(newCredential);

        // Revoke all sessions
        await _sessionStore.RevokeAllForUserAsync(user.Id, ct);

        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.UserPasswordChanged,
            user.TenantId,
            ActorType.User,
            user.Id.ToString(),
            "User",
            user.Id.ToString(),
            now,
            null,
            null), ct);

        return Ok(new { message = "Password has been reset successfully." });
    }

    /// <summary>
    /// POST /api/v1/auth/confirm-password — confirms user password for sensitive operations.
    /// Updates Session.PasswordConfirmedAt timestamp.
    /// </summary>
    [HttpPost("confirm-password")]
    public async Task<IActionResult> ConfirmPassword(
        [FromHeader(Name = "X-Session-Token")] string? sessionToken,
        [FromBody] PasswordConfirmationRequest request,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(sessionToken))
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Session token is required." });
        }

        if (string.IsNullOrWhiteSpace(request.Password))
        {
            return BadRequest(new { error = "invalid_request", error_description = "Password is required." });
        }

        // Validate session
        string sessionHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(sessionToken)));

        Session? session = await _sessionStore.GetAsync(sessionHash, ct);
        if (session is null || !session.IsActive || session.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return Unauthorized(new { error = "invalid_session", error_description = "Invalid or expired session." });
        }

        // Validate password
        bool validPassword = await _userService.ValidatePasswordAsync(session.UserId, request.Password, ct);
        if (!validPassword)
        {
            await _eventPublisher.PublishAsync(new DomainEvent(
                Guid.NewGuid(),
                EventType.UserLoginFailed,
                session.TenantId,
                ActorType.User,
                session.UserId.ToString(),
                "User",
                session.UserId.ToString(),
                DateTimeOffset.UtcNow,
                null,
                new Dictionary<string, object> { ["reason"] = "password_confirmation_failed" }), ct);

            return Unauthorized(new { error = "invalid_password", error_description = "Invalid password." });
        }

        // Update session with password confirmation timestamp
        session.PasswordConfirmedAt = DateTimeOffset.UtcNow;
        await _sessionStore.UpdateAsync(session, ct);

        _logger.LogInformation("Password confirmed for user {UserId}", session.UserId);

        return Ok(new
        {
            message = "Password confirmed successfully.",
            confirmed_at = session.PasswordConfirmedAt
        });
    }

    // ── Private helpers ────────────────────────────────────────────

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

    internal async Task<string> CreateSessionAsync(User user, CancellationToken ct)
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
    /// Generates a device fingerprint from IP address and user agent.
    /// In production, this would be more sophisticated (client-side JS fingerprinting).
    /// </summary>
    private static string GenerateDeviceFingerprint(string? ipAddress, string? userAgent)
    {
        string combined = $"{ipAddress ?? "unknown"}|{userAgent ?? "unknown"}";
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(combined));
        return Convert.ToHexString(hash);
    }

    /// <summary>
    /// Validates password strength based on configured requirements.
    /// Returns null if valid, or error message if validation fails.
    /// </summary>
    private string? ValidatePasswordStrength(string password)
    {
        if (password.Length < _securityOptions.PasswordMinLength)
        {
            return $"Password must be at least {_securityOptions.PasswordMinLength} characters.";
        }

        if (_securityOptions.RequirePasswordUppercase && !password.Any(char.IsUpper))
        {
            return "Password must contain at least one uppercase letter.";
        }

        if (_securityOptions.RequirePasswordLowercase && !password.Any(char.IsLower))
        {
            return "Password must contain at least one lowercase letter.";
        }

        if (_securityOptions.RequirePasswordDigit && !password.Any(char.IsDigit))
        {
            return "Password must contain at least one digit.";
        }

        if (_securityOptions.RequirePasswordSpecialChar && !password.Any(c => !char.IsLetterOrDigit(c)))
        {
            return "Password must contain at least one special character.";
        }

        return null;
    }
}
