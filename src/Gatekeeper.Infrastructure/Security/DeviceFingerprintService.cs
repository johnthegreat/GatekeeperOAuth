using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Generates, validates, and persists device fingerprints for session binding
/// and anomaly detection.
/// </summary>
/// <remarks>
/// Fingerprints are derived from three normalised request headers:
/// <list type="bullet">
///   <item><c>User-Agent</c></item>
///   <item><c>Accept-Language</c></item>
///   <item><c>X-Device-Info</c> (screen resolution, colour depth, etc.)</item>
/// </list>
/// All three values are lower-cased and joined with a pipe delimiter before
/// being hashed with SHA-256, yielding a 64-character lowercase hex string.
/// Comparison is always performed in constant time to prevent timing attacks.
/// </remarks>
public sealed class DeviceFingerprintService : IDeviceFingerprintService
{
    private readonly GatekeeperDbContext _db;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<DeviceFingerprintService> _logger;

    /// <summary>
    /// Initialises a new instance of <see cref="DeviceFingerprintService"/>.
    /// </summary>
    public DeviceFingerprintService(
        GatekeeperDbContext db,
        ITenantProvider tenantProvider,
        ILogger<DeviceFingerprintService> logger)
    {
        _db = db;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public string GenerateFingerprint(string? userAgent, string? acceptLanguage, string? clientHints)
    {
        // Normalise: lower-case and trim each component; replace null with empty string.
        string normalised = string.Concat(
            (userAgent ?? string.Empty).ToLowerInvariant().Trim(),
            "|",
            (acceptLanguage ?? string.Empty).ToLowerInvariant().Trim(),
            "|",
            (clientHints ?? string.Empty).ToLowerInvariant().Trim());

        byte[] hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(normalised));
        return Convert.ToHexString(hashBytes).ToLowerInvariant();
    }

    /// <inheritdoc />
    public bool ValidateFingerprint(string sessionFingerprint, string currentFingerprint)
    {
        // An unbound session (empty fingerprint) is treated as a pass-through.
        if (string.IsNullOrEmpty(sessionFingerprint))
            return true;

        // Constant-time comparison to prevent timing-based side-channel attacks.
        byte[] sessionBytes = Encoding.UTF8.GetBytes(sessionFingerprint);
        byte[] currentBytes = Encoding.UTF8.GetBytes(currentFingerprint);

        return CryptographicOperations.FixedTimeEquals(sessionBytes, currentBytes);
    }

    /// <inheritdoc />
    public async Task BindFingerprintToSessionAsync(
        Guid sessionId,
        string fingerprint,
        CancellationToken ct = default)
    {
        Session? session = await _db.Sessions
            .FirstOrDefaultAsync(s => s.Id == sessionId, ct);

        if (session is null)
        {
            _logger.LogWarning(
                "BindFingerprintToSessionAsync: session {SessionId} not found — fingerprint not bound",
                sessionId);
            return;
        }

        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        DeviceFingerprint record = new()
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            UserId = session.UserId,
            SessionId = sessionId,
            FingerprintHash = fingerprint,
            // Raw header fields are not available here — callers that have access to
            // HttpContext should use the overload that accepts header values directly.
            // TODO:HOOK:PRE_FINGERPRINT_BIND — Phase 5: enrich with raw headers from HttpContext
            CreatedAt = DateTimeOffset.UtcNow,
            LastSeenAt = DateTimeOffset.UtcNow
        };

        _db.DeviceFingerprints.Add(record);

        // Bind the hash to the session row for fast per-request validation.
        session.DeviceFingerprint = fingerprint;

        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Device fingerprint bound to session {SessionId} for user {UserId}",
            sessionId, session.UserId);
    }

    /// <inheritdoc />
    public async Task<bool> DetectAnomalyAsync(
        Guid sessionId,
        string currentFingerprint,
        CancellationToken ct = default)
    {
        Session? session = await _db.Sessions
            .AsNoTracking()
            .FirstOrDefaultAsync(s => s.Id == sessionId, ct);

        if (session is null)
        {
            _logger.LogWarning(
                "DetectAnomalyAsync: session {SessionId} not found — treating as anomaly",
                sessionId);
            return true;
        }

        // A session with no bound fingerprint cannot exhibit an anomaly.
        if (string.IsNullOrEmpty(session.DeviceFingerprint))
            return false;

        bool isMatch = ValidateFingerprint(session.DeviceFingerprint, currentFingerprint);

        if (!isMatch)
        {
            _logger.LogWarning(
                "Device fingerprint mismatch detected for session {SessionId} / user {UserId}",
                sessionId, session.UserId);
        }

        return !isMatch;
    }
}
