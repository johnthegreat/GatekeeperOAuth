using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Database-backed implementation of the sign-up approval workflow.
/// Persists approval requests, enforces state transitions, and publishes
/// domain events so downstream handlers (audit log, webhooks, SSE stream)
/// are notified of all decisions.
/// </summary>
public sealed class SignUpApprovalService : ISignUpApprovalService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ITenantProvider _tenantProvider;
    private readonly ILogger<SignUpApprovalService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="SignUpApprovalService"/>.
    /// </summary>
    public SignUpApprovalService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ITenantProvider tenantProvider,
        ILogger<SignUpApprovalService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _tenantProvider = tenantProvider;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<SignUpApproval> SubmitAsync(
        string email,
        string? displayName,
        string? registrationData,
        CancellationToken ct)
    {
        Guid? tenantId = _tenantProvider.GetCurrentTenantId();

        var approval = new SignUpApproval
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Email = email.Trim().ToLowerInvariant(),
            DisplayName = displayName,
            Status = ApprovalStatus.Pending,
            RequestedAt = DateTime.UtcNow,
            RegistrationData = registrationData
        };

        _db.SignUpApprovals.Add(approval);
        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.SignUpApprovalSubmitted,
            TenantId: tenantId,
            ActorType: ActorType.User,
            ActorId: email,
            TargetType: "SignUpApproval",
            TargetId: approval.Id.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["email"] = email,
                ["approvalId"] = approval.Id
            }
        ), ct);

        _logger.LogInformation(
            "Sign-up approval request submitted for {Email} (id={ApprovalId})",
            email, approval.Id);

        return approval;
    }

    /// <inheritdoc />
    public async Task<SignUpApproval> ApproveAsync(
        Guid id,
        Guid reviewerId,
        string? notes,
        CancellationToken ct)
    {
        SignUpApproval approval = await GetPendingOrThrowAsync(id, ct);

        approval.Status = ApprovalStatus.Approved;
        approval.ReviewedByUserId = reviewerId;
        approval.ReviewerNotes = notes;
        approval.ReviewedAt = DateTime.UtcNow;

        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.SignUpApprovalDecided,
            TenantId: approval.TenantId,
            ActorType: ActorType.Admin,
            ActorId: reviewerId.ToString(),
            TargetType: "SignUpApproval",
            TargetId: approval.Id.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["decision"] = "approved",
                ["email"] = approval.Email,
                ["approvalId"] = approval.Id,
                ["reviewerId"] = reviewerId
            }
        ), ct);

        _logger.LogInformation(
            "Sign-up approval {ApprovalId} approved by reviewer {ReviewerId}",
            approval.Id, reviewerId);

        return approval;
    }

    /// <inheritdoc />
    public async Task<SignUpApproval> RejectAsync(
        Guid id,
        Guid reviewerId,
        string? notes,
        CancellationToken ct)
    {
        SignUpApproval approval = await GetPendingOrThrowAsync(id, ct);

        approval.Status = ApprovalStatus.Rejected;
        approval.ReviewedByUserId = reviewerId;
        approval.ReviewerNotes = notes;
        approval.ReviewedAt = DateTime.UtcNow;

        await _db.SaveChangesAsync(ct);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.SignUpApprovalDecided,
            TenantId: approval.TenantId,
            ActorType: ActorType.Admin,
            ActorId: reviewerId.ToString(),
            TargetType: "SignUpApproval",
            TargetId: approval.Id.ToString(),
            Timestamp: DateTimeOffset.UtcNow,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["decision"] = "rejected",
                ["email"] = approval.Email,
                ["approvalId"] = approval.Id,
                ["reviewerId"] = reviewerId
            }
        ), ct);

        _logger.LogInformation(
            "Sign-up approval {ApprovalId} rejected by reviewer {ReviewerId}",
            approval.Id, reviewerId);

        return approval;
    }

    /// <inheritdoc />
    public async Task<List<SignUpApproval>> ListAsync(
        ApprovalStatus? status,
        int page,
        int pageSize,
        CancellationToken ct)
    {
        IQueryable<SignUpApproval> query = _db.SignUpApprovals.AsNoTracking();

        if (status.HasValue)
            query = query.Where(a => a.Status == status.Value);

        return await query
            .OrderByDescending(a => a.RequestedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<SignUpApproval?> GetByIdAsync(Guid id, CancellationToken ct)
        => await _db.SignUpApprovals
            .AsNoTracking()
            .FirstOrDefaultAsync(a => a.Id == id, ct);

    // ── Private helpers ─────────────────────────────────────────

    /// <summary>
    /// Loads a <see cref="SignUpApproval"/> by <paramref name="id"/> and asserts it is in
    /// <c>Pending</c> status. Throws <see cref="InvalidOperationException"/> otherwise.
    /// </summary>
    private async Task<SignUpApproval> GetPendingOrThrowAsync(Guid id, CancellationToken ct)
    {
        SignUpApproval? approval = await _db.SignUpApprovals
            .FirstOrDefaultAsync(a => a.Id == id, ct);

        if (approval is null)
            throw new InvalidOperationException($"Sign-up approval '{id}' not found.");

        if (approval.Status != ApprovalStatus.Pending)
        {
            throw new InvalidOperationException(
                $"Sign-up approval '{id}' cannot be reviewed: current status is {approval.Status}.");
        }

        return approval;
    }
}
