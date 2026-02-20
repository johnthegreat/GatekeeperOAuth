using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Notifications;

/// <summary>
/// Manages SMS OTP lifecycle: generation, storage (hashed), delivery, and constant-time verification.
/// OTPs are 6-digit codes with a 10-minute TTL and a maximum of 3 verification attempts.
/// The plaintext code is never persisted — only the SHA-256 hash is stored.
/// </summary>
public sealed class SmsOtpService : ISmsOtpService
{
    private const int OtpTtlMinutes = 10;
    private const int MaxAttempts = 3;

    private readonly GatekeeperDbContext _db;
    private readonly ISmsProvider _smsProvider;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<SmsOtpService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="SmsOtpService"/>.
    /// </summary>
    /// <param name="db">Database context.</param>
    /// <param name="smsProvider">SMS delivery abstraction.</param>
    /// <param name="tenantProvider">Resolves the current tenant ID.</param>
    /// <param name="logger">Structured logger.</param>
    public SmsOtpService(
        GatekeeperDbContext db,
        ISmsProvider smsProvider,
        ITenantProvider tenantProvider,
        ILogger<SmsOtpService> logger)
    {
        _db = db;
        _smsProvider = smsProvider;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<bool> SendOtpAsync(Guid userId, string phoneNumber, CancellationToken ct = default)
    {
        // TODO:HOOK:PRE_SMS_OTP_SEND — Phase 5: Custom pre-send validation hook (block-list, carrier lookup, etc.)

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // Invalidate all existing, unexpired OTP codes for this phone number
        // to prevent code accumulation and confusion.
        List<SmsOtpCode> existingCodes = await _db.SmsOtpCodes
            .Where(c => c.PhoneNumber == phoneNumber
                && c.VerifiedAt == null
                && c.ExpiresAt > DateTimeOffset.UtcNow)
            .ToListAsync(ct);

        foreach (SmsOtpCode existing in existingCodes)
        {
            // Force-expire by setting ExpiresAt to now, preserving the record for audit purposes.
            existing.ExpiresAt = DateTimeOffset.UtcNow;
        }

        // Generate cryptographically random 6-digit OTP in range [100000, 999999].
        int otpInt = RandomNumberGenerator.GetInt32(100000, 1000000);
        string otpPlaintext = otpInt.ToString("D6");

        // Hash the plaintext with SHA-256 — only the hash is stored.
        string codeHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(otpPlaintext)));

        DateTimeOffset now = DateTimeOffset.UtcNow;

        var otpCode = new SmsOtpCode
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            UserId = userId,
            PhoneNumber = phoneNumber,
            CodeHash = codeHash,
            AttemptCount = 0,
            CreatedAt = now,
            ExpiresAt = now.AddMinutes(OtpTtlMinutes)
        };

        _db.SmsOtpCodes.Add(otpCode);
        await _db.SaveChangesAsync(ct);

        try
        {
            string message = $"Your Gatekeeper verification code is {otpPlaintext}. It expires in {OtpTtlMinutes} minutes. Do not share it.";
            await _smsProvider.SendSmsAsync(phoneNumber, message, ct);

            _logger.LogInformation(
                "SMS OTP sent to {PhoneNumber} for user {UserId}",
                phoneNumber,
                userId);

            // TODO:HOOK:POST_SMS_OTP_SEND — Phase 5: Post-send hook (rate limiting telemetry, audit enrichment)

            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Failed to send SMS OTP to {PhoneNumber} for user {UserId}",
                phoneNumber,
                userId);

            return false;
        }
    }

    /// <inheritdoc />
    public async Task<Guid?> VerifyOtpAsync(string phoneNumber, string code, CancellationToken ct = default)
    {
        // TODO:HOOK:PRE_SMS_OTP_VERIFY — Phase 5: Pre-verification hook (custom fraud detection, etc.)

        // Hash the submitted code for constant-time comparison against stored hash.
        string submittedHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(code)));

        // Find the most recently created, unexpired, unverified OTP for this phone number.
        SmsOtpCode? otpCode = await _db.SmsOtpCodes
            .Where(c => c.PhoneNumber == phoneNumber
                && c.VerifiedAt == null
                && c.ExpiresAt > DateTimeOffset.UtcNow)
            .OrderByDescending(c => c.CreatedAt)
            .FirstOrDefaultAsync(ct);

        if (otpCode is null)
        {
            _logger.LogWarning(
                "SMS OTP verification failed: no active code found for {PhoneNumber}",
                phoneNumber);
            return null;
        }

        // Increment attempt count before verification to prevent brute force
        // even if the verification logic throws an exception.
        otpCode.AttemptCount++;
        await _db.SaveChangesAsync(ct);

        // Enforce max attempt limit. Checked after increment so the count is persisted.
        if (otpCode.AttemptCount > MaxAttempts)
        {
            _logger.LogWarning(
                "SMS OTP verification failed: max attempts ({MaxAttempts}) exceeded for {PhoneNumber}",
                MaxAttempts,
                phoneNumber);
            return null;
        }

        // Constant-time comparison using CryptographicOperations to prevent timing attacks.
        bool hashMatches = CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(submittedHash),
            Encoding.UTF8.GetBytes(otpCode.CodeHash));

        if (!hashMatches)
        {
            _logger.LogWarning(
                "SMS OTP verification failed: incorrect code for {PhoneNumber}, attempt {AttemptCount}/{MaxAttempts}",
                phoneNumber,
                otpCode.AttemptCount,
                MaxAttempts);
            return null;
        }

        // Mark the OTP as verified.
        otpCode.VerifiedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "SMS OTP verified successfully for user {UserId} on {PhoneNumber}",
            otpCode.UserId,
            phoneNumber);

        // TODO:HOOK:POST_SMS_OTP_VERIFY — Phase 5: Post-verification hook (grant step-up, trigger session upgrade)

        return otpCode.UserId;
    }
}
