using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Implements SHA-256 hash chaining for audit log tamper detection.
/// Each entry's hash is computed as SHA-256(previousHash + serializedLogEntry),
/// forming a tamper-evident chain.
/// </summary>
public sealed class LogIntegrityService : ILogIntegrityService
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<LogIntegrityService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="LogIntegrityService"/>.
    /// </summary>
    /// <param name="db">Database context.</param>
    /// <param name="logger">Logger instance.</param>
    public LogIntegrityService(
        GatekeeperDbContext db,
        ILogger<LogIntegrityService> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<string> ComputeChainHashAsync(Guid auditLogId, CancellationToken ct = default)
    {
        AuditEvent? auditEvent = await _db.AuditEvents
            .AsNoTracking()
            .FirstOrDefaultAsync(e => e.Id == auditLogId, ct);

        if (auditEvent is null)
        {
            throw new InvalidOperationException($"Audit event with ID {auditLogId} not found.");
        }

        // Get the most recent hash in the chain (the previous hash)
        AuditLogHash? lastHash = await _db.AuditLogHashes
            .AsNoTracking()
            .OrderByDescending(h => h.CreatedAt)
            .FirstOrDefaultAsync(ct);

        string previousHash = lastHash?.ChainHash ?? string.Empty;

        return ComputeHash(previousHash, auditEvent);
    }

    /// <inheritdoc />
    public async Task<LogIntegrityCheckResult> VerifyIntegrityAsync(
        DateTime? from, DateTime? to, CancellationToken ct = default)
    {
        // Build the query for hash entries within the date range
        IQueryable<AuditLogHash> hashQuery = _db.AuditLogHashes
            .AsNoTracking()
            .OrderBy(h => h.CreatedAt);

        if (from.HasValue)
        {
            DateTimeOffset fromOffset = new(from.Value, TimeSpan.Zero);
            hashQuery = hashQuery.Where(h => h.CreatedAt >= fromOffset);
        }

        if (to.HasValue)
        {
            DateTimeOffset toOffset = new(to.Value.Date.AddDays(1), TimeSpan.Zero);
            hashQuery = hashQuery.Where(h => h.CreatedAt < toOffset);
        }

        List<AuditLogHash> hashes = await hashQuery.ToListAsync(ct);

        if (hashes.Count == 0)
        {
            return new LogIntegrityCheckResult
            {
                IsValid = true,
                TotalChecked = 0,
                ValidCount = 0,
                InvalidCount = 0,
                TamperedEntryIds = []
            };
        }

        // Get all referenced audit event IDs
        List<Guid> auditEventIds = hashes.Select(h => h.AuditLogId).ToList();
        Dictionary<Guid, AuditEvent> auditEvents = await _db.AuditEvents
            .AsNoTracking()
            .Where(e => auditEventIds.Contains(e.Id))
            .ToDictionaryAsync(e => e.Id, ct);

        int validCount = 0;
        int invalidCount = 0;
        List<Guid> tamperedIds = [];

        // If we're checking from a range starting point (not the beginning of the chain),
        // we need the hash entry just before the range to validate the first entry.
        string expectedPreviousHash;
        if (from.HasValue)
        {
            DateTimeOffset fromOffset = new(from.Value, TimeSpan.Zero);
            AuditLogHash? precedingHash = await _db.AuditLogHashes
                .AsNoTracking()
                .Where(h => h.CreatedAt < fromOffset)
                .OrderByDescending(h => h.CreatedAt)
                .FirstOrDefaultAsync(ct);

            expectedPreviousHash = precedingHash?.ChainHash ?? string.Empty;
        }
        else
        {
            expectedPreviousHash = string.Empty;
        }

        foreach (AuditLogHash hash in hashes)
        {
            // Verify the previous hash link
            if (hash.PreviousHash != expectedPreviousHash)
            {
                _logger.LogWarning(
                    "Hash chain break detected at AuditLogId {AuditLogId}: expected previous hash {Expected}, found {Actual}",
                    hash.AuditLogId,
                    expectedPreviousHash,
                    hash.PreviousHash);

                invalidCount++;
                tamperedIds.Add(hash.AuditLogId);
                expectedPreviousHash = hash.ChainHash;
                continue;
            }

            // Verify the chain hash itself
            if (auditEvents.TryGetValue(hash.AuditLogId, out AuditEvent? auditEvent))
            {
                string expectedHash = ComputeHash(hash.PreviousHash, auditEvent);

                if (hash.ChainHash != expectedHash)
                {
                    _logger.LogWarning(
                        "Tampered audit log entry detected: AuditLogId {AuditLogId}",
                        hash.AuditLogId);

                    invalidCount++;
                    tamperedIds.Add(hash.AuditLogId);
                }
                else
                {
                    validCount++;
                }
            }
            else
            {
                // Audit event was deleted — this is tampering
                _logger.LogWarning(
                    "Missing audit log entry detected: AuditLogId {AuditLogId} (hash exists but event is gone)",
                    hash.AuditLogId);

                invalidCount++;
                tamperedIds.Add(hash.AuditLogId);
            }

            expectedPreviousHash = hash.ChainHash;
        }

        return new LogIntegrityCheckResult
        {
            IsValid = invalidCount == 0,
            TotalChecked = hashes.Count,
            ValidCount = validCount,
            InvalidCount = invalidCount,
            TamperedEntryIds = tamperedIds
        };
    }

    /// <inheritdoc />
    public async Task AppendHashAsync(Guid auditLogId, CancellationToken ct = default)
    {
        AuditEvent? auditEvent = await _db.AuditEvents
            .AsNoTracking()
            .FirstOrDefaultAsync(e => e.Id == auditLogId, ct);

        if (auditEvent is null)
        {
            _logger.LogWarning("Cannot append hash: audit event {AuditLogId} not found", auditLogId);
            return;
        }

        // Get the most recent hash in the chain
        AuditLogHash? lastHash = await _db.AuditLogHashes
            .AsNoTracking()
            .OrderByDescending(h => h.CreatedAt)
            .FirstOrDefaultAsync(ct);

        string previousHash = lastHash?.ChainHash ?? string.Empty;
        string chainHash = ComputeHash(previousHash, auditEvent);

        var hashEntry = new AuditLogHash
        {
            Id = Guid.NewGuid(),
            AuditLogId = auditLogId,
            ChainHash = chainHash,
            PreviousHash = previousHash,
            CreatedAt = DateTimeOffset.UtcNow
        };

        _db.AuditLogHashes.Add(hashEntry);
        await _db.SaveChangesAsync(ct);

        _logger.LogDebug("Appended chain hash for audit event {AuditLogId}", auditLogId);
    }

    /// <summary>
    /// Computes SHA-256 hash of the concatenation of the previous hash and the serialized audit event.
    /// </summary>
    private static string ComputeHash(string previousHash, AuditEvent auditEvent)
    {
        // Serialize the audit event in a deterministic way
        string serialized = JsonSerializer.Serialize(new
        {
            auditEvent.Id,
            auditEvent.TenantId,
            EventType = auditEvent.EventType.ToString(),
            ActorType = auditEvent.ActorType.ToString(),
            auditEvent.ActorId,
            auditEvent.TargetType,
            auditEvent.TargetId,
            auditEvent.IpAddress,
            auditEvent.UserAgent,
            auditEvent.CorrelationId,
            auditEvent.Details,
            CreatedAt = auditEvent.CreatedAt.ToUnixTimeMilliseconds()
        }, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            WriteIndented = false
        });

        string input = previousHash + serialized;
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexStringLower(hash);
    }
}
