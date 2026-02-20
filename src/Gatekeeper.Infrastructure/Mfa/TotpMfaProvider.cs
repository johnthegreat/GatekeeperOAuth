using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using OtpNet;

namespace Gatekeeper.Infrastructure.Mfa;

/// <summary>
/// TOTP MFA provider (RFC 6238).
/// TOTP secrets are stored encrypted (not hashed) since they must be retrievable.
/// Backup codes are stored as SHA-256 hashes.
/// </summary>
public sealed class TotpMfaProvider : IMfaProvider
{
    private readonly GatekeeperDbContext _db;
    private readonly IKeyEncryptionService _encryption;
    private readonly ILogger<TotpMfaProvider> _logger;

    /// <inheritdoc />
    public string ProviderType => "totp";

    public TotpMfaProvider(
        GatekeeperDbContext db,
        IKeyEncryptionService encryption,
        ILogger<TotpMfaProvider> logger)
    {
        _db = db;
        _encryption = encryption;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<MfaSetupResult> SetupAsync(Guid userId, CancellationToken ct)
    {
        // Check if already has active TOTP
        bool hasTotp = await _db.UserCredentials
            .AnyAsync(c => c.UserId == userId
                && c.CredentialType == CredentialType.Totp
                && c.IsActive, ct);

        if (hasTotp)
        {
            return new MfaSetupResult(false, Error: "TOTP is already configured.");
        }

        // Generate 20-byte secret
        byte[] secretBytes = RandomNumberGenerator.GetBytes(20);
        string base32Secret = Base32Encoding.ToString(secretBytes);

        // Encrypt secret for storage (not hash — must be retrievable)
        string encryptedSecret = _encryption.Encrypt(secretBytes);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        // Create TOTP credential (inactive until confirmed)
        var totpCredential = new UserCredential
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            CredentialType = CredentialType.Totp,
            HashedValue = encryptedSecret,
            IsActive = false, // Activated after confirm-setup
            CreatedAt = now,
            UpdatedAt = now
        };

        _db.UserCredentials.Add(totpCredential);

        // Generate 10 backup codes
        var backupCodes = new List<string>(10);
        for (int i = 0; i < 10; i++)
        {
            string backupCode = GenerateBackupCode();
            backupCodes.Add(backupCode);

            string backupHash = Convert.ToHexString(
                SHA256.HashData(Encoding.UTF8.GetBytes(backupCode)));

            _db.UserCredentials.Add(new UserCredential
            {
                Id = Guid.NewGuid(),
                UserId = userId,
                CredentialType = CredentialType.BackupCode,
                HashedValue = backupHash,
                IsActive = true,
                CreatedAt = now,
                UpdatedAt = now
            });
        }

        await _db.SaveChangesAsync(ct);

        // Get user email for QR URI
        User? user = await _db.Users.FindAsync([userId], ct);
        string accountName = user?.Email ?? user?.Username ?? userId.ToString();

        string qrUri = $"otpauth://totp/Gatekeeper:{accountName}?secret={base32Secret}&issuer=Gatekeeper&algorithm=SHA1&digits=6&period=30";

        _logger.LogInformation("TOTP setup initiated for user {UserId}", userId);

        return new MfaSetupResult(
            true,
            Secret: base32Secret,
            QrCodeUri: qrUri,
            BackupCodes: backupCodes);
    }

    /// <inheritdoc />
    public async Task<bool> VerifyAsync(Guid userId, string code, CancellationToken ct)
    {
        // Try TOTP verification first
        UserCredential? totpCredential = await _db.UserCredentials
            .FirstOrDefaultAsync(c => c.UserId == userId
                && c.CredentialType == CredentialType.Totp, ct);

        if (totpCredential is null)
            return false;

        // Decrypt the secret
        byte[] secretBytes = _encryption.Decrypt(totpCredential.HashedValue);

        var totp = new Totp(secretBytes);
        bool verified = totp.VerifyTotp(code, out _, VerificationWindow.RfcSpecifiedNetworkDelay);

        if (verified)
        {
            // Activate the credential if not yet active (confirm-setup flow)
            if (!totpCredential.IsActive)
            {
                totpCredential.IsActive = true;
                totpCredential.UpdatedAt = DateTimeOffset.UtcNow;
                await _db.SaveChangesAsync(ct);
            }
            return true;
        }

        // Try backup codes
        string codeHash = Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(code)));

        UserCredential? backupCode = await _db.UserCredentials
            .FirstOrDefaultAsync(c => c.UserId == userId
                && c.CredentialType == CredentialType.BackupCode
                && c.HashedValue == codeHash
                && c.IsActive, ct);

        if (backupCode is not null)
        {
            backupCode.IsActive = false;
            backupCode.UpdatedAt = DateTimeOffset.UtcNow;
            await _db.SaveChangesAsync(ct);

            _logger.LogInformation("Backup code used by user {UserId}", userId);
            return true;
        }

        return false;
    }

    private static string GenerateBackupCode()
    {
        const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        Span<byte> randomBytes = stackalloc byte[8];
        RandomNumberGenerator.Fill(randomBytes);

        var sb = new StringBuilder(8);
        for (int i = 0; i < 8; i++)
        {
            sb.Append(chars[randomBytes[i] % chars.Length]);
        }
        return sb.ToString();
    }
}
