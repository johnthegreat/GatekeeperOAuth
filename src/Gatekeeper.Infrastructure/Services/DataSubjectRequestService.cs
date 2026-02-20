using System.Text.Json;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Processes Data Subject Access Requests (DSARs) in compliance with GDPR Articles 15, 16, and 17.
/// Publishes <see cref="EventType.DsarCreated"/> and <see cref="EventType.DsarCompleted"/> domain events.
/// </summary>
public sealed class DataSubjectRequestService : IDataSubjectRequestService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<DataSubjectRequestService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="DataSubjectRequestService"/>.
    /// </summary>
    public DataSubjectRequestService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<DataSubjectRequestService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<DataSubjectRequest> CreateAsync(
        Guid userId,
        DataSubjectRequestType type,
        string? notes,
        CancellationToken ct)
    {
        Guid? tenantId = _tenantProvider.GetCurrentTenantId();

        bool userExists = await _db.Users.AnyAsync(u => u.Id == userId, ct);
        if (!userExists)
            throw new InvalidOperationException($"User {userId} not found.");

        var request = new DataSubjectRequest
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            TenantId = tenantId,
            Type = type,
            Status = DataSubjectRequestStatus.Pending,
            Notes = notes,
            CreatedAt = DateTime.UtcNow
        };

        _db.DataSubjectRequests.Add(request);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.DsarCreated,
            tenantId,
            ActorType.Admin,
            null,
            "DataSubjectRequest",
            request.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["user_id"] = userId.ToString(),
                ["request_type"] = type.ToString()
            }), ct);

        _logger.LogInformation(
            "DSAR {RequestId} of type {Type} created for user {UserId}",
            request.Id, type, userId);

        return request;
    }

    /// <inheritdoc />
    public async Task<DataSubjectRequest?> GetByIdAsync(Guid id, CancellationToken ct)
    {
        return await _db.DataSubjectRequests
            .Include(r => r.User)
            .FirstOrDefaultAsync(r => r.Id == id, ct);
    }

    /// <inheritdoc />
    public async Task<List<DataSubjectRequest>> ListAsync(
        int page,
        int pageSize,
        DataSubjectRequestStatus? status,
        CancellationToken ct)
    {
        IQueryable<DataSubjectRequest> query = _db.DataSubjectRequests
            .Include(r => r.User)
            .AsNoTracking();

        if (status.HasValue)
            query = query.Where(r => r.Status == status.Value);

        return await query
            .OrderByDescending(r => r.CreatedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<DataSubjectRequest> ProcessAsync(Guid id, CancellationToken ct)
    {
        DataSubjectRequest request = await _db.DataSubjectRequests
            .Include(r => r.User)
            .FirstOrDefaultAsync(r => r.Id == id, ct)
            ?? throw new InvalidOperationException($"DSAR {id} not found.");

        if (request.Status == DataSubjectRequestStatus.Completed)
            throw new InvalidOperationException($"DSAR {id} is already completed.");

        if (request.Status == DataSubjectRequestStatus.Rejected)
            throw new InvalidOperationException($"DSAR {id} has been rejected and cannot be processed.");

        // Mark as in-progress during processing
        request.Status = DataSubjectRequestStatus.InProgress;
        await _db.SaveChangesAsync(ct);

        switch (request.Type)
        {
            case DataSubjectRequestType.Export:
                await ProcessExportAsync(request, ct);
                break;

            case DataSubjectRequestType.Delete:
                await ProcessDeleteAsync(request, ct);
                break;

            case DataSubjectRequestType.Rectify:
                // Rectification is a manual workflow — mark as completed for admin acknowledgement.
                break;
        }

        request.Status = DataSubjectRequestStatus.Completed;
        request.CompletedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.DsarCompleted,
            request.TenantId,
            ActorType.Admin,
            null,
            "DataSubjectRequest",
            request.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["user_id"] = request.UserId.ToString(),
                ["request_type"] = request.Type.ToString()
            }), ct);

        _logger.LogInformation(
            "DSAR {RequestId} of type {Type} completed for user {UserId}",
            request.Id, request.Type, request.UserId);

        return request;
    }

    /// <inheritdoc />
    public async Task<DataSubjectRequest> UpdateStatusAsync(
        Guid id,
        DataSubjectRequestStatus status,
        CancellationToken ct)
    {
        DataSubjectRequest request = await _db.DataSubjectRequests
            .FirstOrDefaultAsync(r => r.Id == id, ct)
            ?? throw new InvalidOperationException($"DSAR {id} not found.");

        request.Status = status;
        if (status is DataSubjectRequestStatus.Completed or DataSubjectRequestStatus.Rejected)
            request.CompletedAt = DateTime.UtcNow;

        await _db.SaveChangesAsync(ct);
        return request;
    }

    // ── Private Helpers ──────────────────────────────────────────────────

    private async Task ProcessExportAsync(DataSubjectRequest request, CancellationToken ct)
    {
        User? user = await _db.Users
            .AsNoTracking()
            .FirstOrDefaultAsync(u => u.Id == request.UserId, ct);

        List<Consent> consents = await _db.Consents
            .AsNoTracking()
            .Where(c => c.UserId == request.UserId)
            .ToListAsync(ct);

        List<AuditEvent> auditEvents = await _db.AuditEvents
            .AsNoTracking()
            .Where(e => e.TargetId == request.UserId.ToString())
            .OrderByDescending(e => e.CreatedAt)
            .Take(1000)
            .ToListAsync(ct);

        var exportPayload = new
        {
            exported_at = DateTime.UtcNow,
            user = user is null ? null : new
            {
                user.Id,
                user.Username,
                user.Email,
                user.DisplayName,
                user.EmailVerified,
                user.Status,
                user.CreatedAt,
                user.LastLoginAt
            },
            consents = consents.Select(c => new
            {
                c.Id,
                c.ClientId,
                c.GrantedScopes,
                c.CreatedAt,
                c.RevokedAt
            }),
            audit_events = auditEvents.Select(e => new
            {
                e.Id,
                e.EventType,
                e.ActorType,
                e.CreatedAt,
                e.CorrelationId
            })
        };

        request.ResponseData = JsonSerializer.Serialize(exportPayload, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower
        });
    }

    private async Task ProcessDeleteAsync(DataSubjectRequest request, CancellationToken ct)
    {
        User? user = await _db.Users.FirstOrDefaultAsync(u => u.Id == request.UserId, ct);
        if (user is null)
            return;

        // Anonymize PII — do not hard-delete to preserve referential integrity and audit trail.
        string anonymizedSuffix = request.UserId.ToString("N")[..8];
        user.Email = $"deleted_{anonymizedSuffix}@anonymized.invalid";
        user.Username = $"deleted_{anonymizedSuffix}";
        user.DisplayName = null;
        user.Status = UserStatus.Deleted;
        user.IsActive = false;
        user.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "User {UserId} anonymized as part of DSAR {RequestId} (Delete)",
            request.UserId, request.Id);
    }
}
