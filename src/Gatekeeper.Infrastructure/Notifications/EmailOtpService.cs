using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Notifications;

/// <summary>
/// Implementation of <see cref="IEmailOtpService"/> that stores SHA-256 hashed
/// 6-digit OTP codes in the database with a 10-minute TTL. Plaintext codes are
/// returned to the caller once and never persisted. Maximum 3 verification attempts.
/// </summary>
public sealed class EmailOtpService : IEmailOtpService
{
    private readonly GatekeeperDbContext _db;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<EmailOtpService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="EmailOtpService"/>.
    /// </summary>
    /// <param name="db">The database context.</param>
    /// <param name="tenantProvider">The tenant provider for multi-tenant context.</param>
    /// <param name="logger">The logger instance.</param>
    public EmailOtpService(
        GatekeeperDbContext db,
        ITenantProvider tenantProvider,
        ILogger<EmailOtpService> logger)
    {
        _db = db;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<string> GenerateOtpAsync(Guid userId, string email, CancellationToken ct = default)
    {
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        // Invalidate any existing unexpired codes for the same email
        List<EmailOtpCode> existingCodes = await _db.EmailOtpCodes
            .Where(c => c.Email == email
                && c.ExpiresAt > DateTimeOffset.UtcNow
                && c.VerifiedAt == null)
            .ToListAsync(ct);

        foreach (EmailOtpCode existingCode in existingCodes)
        {
            existingCode.ExpiresAt = DateTimeOffset.UtcNow;
        }

        // Generate a 6-digit OTP code
        int otpValue = RandomNumberGenerator.GetInt32(100000, 1000000);
        string codePlaintext = otpValue.ToString("D6");
        string codeHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(codePlaintext)));

        var otpCode = new EmailOtpCode
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            UserId = userId,
            CodeHash = codeHash,
            Email = email,
            AttemptCount = 0,
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10)
        };

        _db.EmailOtpCodes.Add(otpCode);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Email OTP generated for user {UserId} with email {Email}",
            userId,
            email);

        return codePlaintext;
    }

    /// <inheritdoc />
    public async Task<Guid?> VerifyOtpAsync(string email, string code, CancellationToken ct = default)
    {
        string codeHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(code)));

        // Find the latest unexpired, non-verified code for this email
        EmailOtpCode? otpCode = await _db.EmailOtpCodes
            .Where(c => c.Email == email
                && c.ExpiresAt > DateTimeOffset.UtcNow
                && c.VerifiedAt == null
                && c.AttemptCount < 3)
            .OrderByDescending(c => c.CreatedAt)
            .FirstOrDefaultAsync(ct);

        if (otpCode is null)
        {
            _logger.LogWarning(
                "Email OTP verification failed: no valid code found for email {Email}",
                email);
            return null;
        }

        // Increment attempt count regardless of outcome
        otpCode.AttemptCount++;

        // Constant-time comparison on the hash bytes to prevent timing attacks
        byte[] storedHashBytes = Convert.FromHexString(otpCode.CodeHash);
        byte[] providedHashBytes = Convert.FromHexString(codeHash);

        bool hashMatch = CryptographicOperations.FixedTimeEquals(storedHashBytes, providedHashBytes);

        if (!hashMatch)
        {
            await _db.SaveChangesAsync(ct);

            _logger.LogWarning(
                "Email OTP verification failed: code mismatch for email {Email}, attempt {AttemptCount}/3",
                email,
                otpCode.AttemptCount);

            return null;
        }

        // Check attempt count after increment (must still be <= 3 at this point)
        if (otpCode.AttemptCount > 3)
        {
            await _db.SaveChangesAsync(ct);

            _logger.LogWarning(
                "Email OTP verification failed: max attempts exceeded for email {Email}",
                email);

            return null;
        }

        // Mark as verified
        otpCode.VerifiedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Email OTP verified successfully for user {UserId} with email {Email}",
            otpCode.UserId,
            email);

        return otpCode.UserId;
    }
}
