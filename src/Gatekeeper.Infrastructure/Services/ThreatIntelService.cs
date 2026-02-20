using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Configuration;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Threat intelligence service with IP reputation, credential stuffing detection,
/// and integration hooks for external feeds (AbuseIPDB, IPQualityScore).
/// </summary>
public sealed class ThreatIntelService : IThreatIntelService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ThreatIntelOptions _options;
    private readonly ILogger<ThreatIntelService> _logger;

    public ThreatIntelService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        IHttpClientFactory httpClientFactory,
        IOptions<ThreatIntelOptions> options,
        ILogger<ThreatIntelService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _httpClientFactory = httpClientFactory;
        _options = options.Value;
        _logger = logger;
    }

    public async Task<ThreatIntelResult> CheckIpAsync(string ipAddress, Guid tenantId, CancellationToken ct = default)
    {
        // Check local database first
        var entries = await _db.Set<ThreatIntelEntry>()
            .Where(e => e.IndicatorValue == ipAddress
                     && e.IndicatorType == "IP"
                     && (e.TenantId == tenantId || e.TenantId == Guid.Empty)
                     && (e.ExpiresAt == null || e.ExpiresAt > DateTimeOffset.UtcNow))
            .ToListAsync(ct);

        if (entries.Count > 0)
        {
            var maxScore = entries.Max(e => e.ThreatScore);
            var isBlocked = entries.Any(e => e.IsBlocked);
            var categories = entries.Where(e => e.Category != null).Select(e => e.Category!).Distinct().ToList();
            var sources = entries.Select(e => e.Source).Distinct().ToList();

            if (maxScore >= _options.BlockThreshold || isBlocked)
            {
                await _eventPublisher.PublishAsync(new DomainEvent(
                    Guid.NewGuid(),
                    EventType.ThreatIntelAlertRaised,
                    tenantId,
                    ActorType.System,
                    null,
                    "IP",
                    ipAddress,
                    DateTimeOffset.UtcNow,
                    null,
                    new Dictionary<string, object>
                    {
                        ["threatScore"] = maxScore,
                        ["categories"] = string.Join(",", categories),
                        ["blocked"] = isBlocked,
                        ["source"] = "ThreatIntel"
                    }), ct);
            }

            return new ThreatIntelResult(
                maxScore >= _options.BlockThreshold,
                maxScore,
                isBlocked,
                categories.FirstOrDefault(),
                sources.FirstOrDefault(),
                categories);
        }

        return new ThreatIntelResult(false, 0, false, null, null, null);
    }

    public async Task<CredentialStuffingResult> DetectCredentialStuffingAsync(string ipAddress, Guid tenantId, CancellationToken ct = default)
    {
        var windowStart = DateTimeOffset.UtcNow.AddMinutes(-_options.CredentialStuffingWindowMinutes);

        // Query audit events for failed login attempts from this IP
        var failedAttempts = await _db.AuditEvents
            .Where(e => e.TenantId == tenantId
                     && e.EventType == EventType.UserLoginFailed
                     && e.CreatedAt >= windowStart
                     && e.IpAddress == ipAddress)
            .ToListAsync(ct);

        var failedCount = failedAttempts.Count;
        var uniqueUsernames = failedAttempts
            .Where(e => e.TargetId != null)
            .Select(e => e.TargetId)
            .Distinct()
            .Count();

        // Also check unique IPs targeting same usernames
        var targetUsernames = failedAttempts
            .Where(e => e.TargetId != null)
            .Select(e => e.TargetId!)
            .Distinct()
            .ToList();

        var uniqueIps = 1; // At least the current IP
        if (targetUsernames.Count > 0)
        {
            uniqueIps = await _db.AuditEvents
                .Where(e => e.TenantId == tenantId
                         && e.EventType == EventType.UserLoginFailed
                         && e.CreatedAt >= windowStart
                         && targetUsernames.Contains(e.TargetId!))
                .Select(e => e.IpAddress)
                .Distinct()
                .CountAsync(ct);
        }

        // Calculate suspicion score
        int suspiciousScore = 0;
        string? reason = null;

        if (failedCount >= _options.CredentialStuffingThreshold)
        {
            suspiciousScore += 40;
            reason = $"High failure rate: {failedCount} attempts in {_options.CredentialStuffingWindowMinutes}m";
        }

        if (uniqueUsernames >= _options.CredentialStuffingUniqueUsernames)
        {
            suspiciousScore += 40;
            reason = (reason != null ? reason + "; " : "") +
                     $"Many unique usernames: {uniqueUsernames}";
        }

        if (uniqueIps > 3)
        {
            suspiciousScore += 20;
            reason = (reason != null ? reason + "; " : "") +
                     $"Distributed attack: {uniqueIps} source IPs";
        }

        bool isCredentialStuffing = suspiciousScore >= 60;

        if (isCredentialStuffing)
        {
            // Auto-add to threat intel
            await UpsertEntryAsync(new ThreatIntelEntry
            {
                TenantId = tenantId,
                IndicatorType = "IP",
                IndicatorValue = ipAddress,
                ThreatScore = suspiciousScore,
                Source = "Internal",
                Category = "Credential Stuffing",
                IsBlocked = suspiciousScore >= _options.BlockThreshold,
                ExpiresAt = DateTimeOffset.UtcNow.AddDays(_options.EntryTtlDays > 0 ? _options.EntryTtlDays : 30)
            }, ct);
        }

        return new CredentialStuffingResult(
            isCredentialStuffing,
            suspiciousScore,
            failedCount,
            uniqueUsernames,
            uniqueIps,
            reason);
    }

    public async Task<ThreatIntelSummaryDto> GetSummaryAsync(Guid tenantId, CancellationToken ct = default)
    {
        var query = _db.Set<ThreatIntelEntry>()
            .Where(e => e.TenantId == tenantId || e.TenantId == Guid.Empty);

        var totalEntries = await query.CountAsync(ct);
        var blockedIps = await query.CountAsync(e => e.IsBlocked && e.IndicatorType == "IP", ct);
        var activeThreats = await query.CountAsync(e => e.ThreatScore >= _options.BlockThreshold
            && (e.ExpiresAt == null || e.ExpiresAt > DateTimeOffset.UtcNow), ct);
        var credentialStuffing = await query.CountAsync(e => e.Category == "Credential Stuffing", ct);
        var highThreat = await query.CountAsync(e => e.ThreatScore >= 80, ct);
        var lastUpdate = await query.MaxAsync(e => (DateTimeOffset?)e.LastUpdatedAt, ct);

        // Group by category
        var categories = await query
            .Where(e => e.Category != null)
            .GroupBy(e => e.Category!)
            .Select(g => new { Category = g.Key, Count = g.Count() })
            .ToListAsync(ct);

        // Group by source
        var sources = await query
            .GroupBy(e => e.Source)
            .Select(g => new { Source = g.Key, Count = g.Count() })
            .ToListAsync(ct);

        return new ThreatIntelSummaryDto(
            totalEntries,
            blockedIps,
            activeThreats,
            credentialStuffing,
            highThreat,
            lastUpdate,
            categories.ToDictionary(c => c.Category, c => c.Count),
            sources.ToDictionary(s => s.Source, s => s.Count));
    }

    public async Task<ThreatIntelEntry> UpsertEntryAsync(ThreatIntelEntry entry, CancellationToken ct = default)
    {
        var existing = await _db.Set<ThreatIntelEntry>()
            .FirstOrDefaultAsync(e => e.IndicatorType == entry.IndicatorType
                                   && e.IndicatorValue == entry.IndicatorValue
                                   && e.TenantId == entry.TenantId, ct);

        if (existing is not null)
        {
            existing.ThreatScore = Math.Max(existing.ThreatScore, entry.ThreatScore);
            existing.IsBlocked = existing.IsBlocked || entry.IsBlocked;
            existing.Category = entry.Category ?? existing.Category;
            existing.Source = entry.Source;
            existing.LastUpdatedAt = DateTimeOffset.UtcNow;
            existing.ExpiresAt = entry.ExpiresAt;
            existing.Metadata = entry.Metadata ?? existing.Metadata;
            await _db.SaveChangesAsync(ct);
            return existing;
        }

        entry.Id = Guid.NewGuid();
        entry.FirstSeenAt = DateTimeOffset.UtcNow;
        entry.LastUpdatedAt = DateTimeOffset.UtcNow;
        _db.Set<ThreatIntelEntry>().Add(entry);
        await _db.SaveChangesAsync(ct);
        return entry;
    }

    public async Task<bool> RemoveEntryAsync(Guid entryId, CancellationToken ct = default)
    {
        var entry = await _db.Set<ThreatIntelEntry>()
            .FirstOrDefaultAsync(e => e.Id == entryId, ct);
        if (entry is null) return false;

        _db.Set<ThreatIntelEntry>().Remove(entry);
        await _db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<List<ThreatIntelEntry>> GetBlocklistAsync(Guid tenantId, CancellationToken ct = default)
    {
        return await _db.Set<ThreatIntelEntry>()
            .Where(e => (e.TenantId == tenantId || e.TenantId == Guid.Empty)
                     && e.IsBlocked
                     && (e.ExpiresAt == null || e.ExpiresAt > DateTimeOffset.UtcNow))
            .OrderByDescending(e => e.ThreatScore)
            .ToListAsync(ct);
    }

    public async Task<int> RefreshFeedsAsync(Guid tenantId, CancellationToken ct = default)
    {
        int entriesAdded = 0;

        // TODO:HOOK:ExternalThreatFeed — Phase 8: integrate AbuseIPDB/IPQualityScore APIs
        // In production, this would call AbuseIPDB/IPQualityScore APIs using _httpClientFactory.
        // For now, just expire old entries.
        var expired = await _db.Set<ThreatIntelEntry>()
            .Where(e => e.ExpiresAt != null && e.ExpiresAt <= DateTimeOffset.UtcNow)
            .ToListAsync(ct);

        if (expired.Count > 0)
        {
            foreach (var entry in expired)
                _db.Set<ThreatIntelEntry>().Remove(entry);
            await _db.SaveChangesAsync(ct);
            _logger.LogInformation("Removed {Count} expired threat intel entries", expired.Count);
        }

        return entriesAdded;
    }

    public async Task<List<ThreatIntelEntry>> GetEntriesByTypeAsync(Guid tenantId, string indicatorType, int skip = 0, int take = 50, CancellationToken ct = default)
    {
        return await _db.Set<ThreatIntelEntry>()
            .Where(e => (e.TenantId == tenantId || e.TenantId == Guid.Empty)
                     && e.IndicatorType == indicatorType)
            .OrderByDescending(e => e.ThreatScore)
            .Skip(skip)
            .Take(take)
            .ToListAsync(ct);
    }
}
