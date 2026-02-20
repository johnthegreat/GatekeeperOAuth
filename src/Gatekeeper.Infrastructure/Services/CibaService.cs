using System.Security.Cryptography;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Orchestrates the full lifecycle of a CIBA (Client-Initiated Backchannel
/// Authentication) request: initiation, status checking, approval/denial,
/// and token-issuance consumption.
/// </summary>
public sealed class CibaService : ICibaService
{
    /// <summary>Default expiry for a CIBA auth request in seconds.</summary>
    private const int DefaultExpirySeconds = 120;

    /// <summary>Maximum allowed expiry for a CIBA auth request in seconds.</summary>
    private const int MaxExpirySeconds = 300;

    /// <summary>Default polling interval in seconds for poll-mode clients.</summary>
    private const int DefaultIntervalSeconds = 5;

    /// <summary>Length of the random auth_req_id in bytes before Base64 encoding.</summary>
    private const int AuthReqIdByteLength = 32;

    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<CibaService> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="CibaService"/> class.
    /// </summary>
    /// <param name="db">The database context for persisting CIBA requests.</param>
    /// <param name="eventPublisher">The domain event publisher.</param>
    /// <param name="logger">The logger instance.</param>
    public CibaService(
        GatekeeperDbContext db,
        IEventPublisher eventPublisher,
        ILogger<CibaService> logger)
    {
        _db = db;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<CibaAuthenticationResponse> InitiateAsync(
        Guid clientId, CibaAuthenticationRequest request, CancellationToken ct)
    {
        // Generate a cryptographically random auth_req_id (32 bytes, URL-safe Base64).
        byte[] randomBytes = RandomNumberGenerator.GetBytes(AuthReqIdByteLength);
        string authReqId = Convert.ToBase64String(randomBytes)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');

        // Determine expiry: honor requested_expiry within bounds, else default.
        int expirySeconds = DefaultExpirySeconds;
        if (request.RequestedExpiry.HasValue)
        {
            expirySeconds = Math.Clamp(request.RequestedExpiry.Value, 1, MaxExpirySeconds);
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;

        CibaAuthRequest entity = new()
        {
            Id = Guid.NewGuid(),
            AuthReqId = authReqId,
            ClientId = clientId,
            Scope = request.Scope,
            BindingMessage = request.BindingMessage,
            UserCode = request.UserCode,
            Status = CibaRequestStatus.Pending,
            NotificationMode = CibaNotificationMode.Poll, // Default; caller can override via endpoint logic.
            ClientNotificationToken = request.ClientNotificationToken,
            RequestedExpiry = request.RequestedExpiry,
            ExpiresAt = now.AddSeconds(expirySeconds),
            CreatedAt = now
        };

        _db.CibaAuthRequests.Add(entity);
        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "CIBA request initiated for client {ClientId}, auth_req_id issued, expires in {ExpiresIn}s",
            clientId, expirySeconds);

        // Publish CibaRequestInitiated event.
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.CibaRequestInitiated,
            entity.TenantId == Guid.Empty ? null : entity.TenantId,
            ActorType.Client,
            clientId.ToString(),
            "CibaAuthRequest",
            entity.Id.ToString(),
            now,
            null,
            new Dictionary<string, object>
            {
                ["auth_req_id"] = authReqId,
                ["expires_in"] = expirySeconds,
                ["scope"] = request.Scope
            }
        ), ct);

        return new CibaAuthenticationResponse
        {
            AuthReqId = authReqId,
            ExpiresIn = expirySeconds,
            Interval = DefaultIntervalSeconds
        };
    }

    /// <inheritdoc />
    public async Task<CibaRequestStatus> GetStatusAsync(string authReqId, CancellationToken ct)
    {
        CibaAuthRequest? entity = await _db.CibaAuthRequests
            .AsNoTracking()
            .FirstOrDefaultAsync(r => r.AuthReqId == authReqId, ct);

        if (entity is null)
        {
            return CibaRequestStatus.Denied; // Not found treated as terminal state.
        }

        // If the request is still Pending but has expired, report Expired.
        if (entity.Status == CibaRequestStatus.Pending && entity.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return CibaRequestStatus.Expired;
        }

        return entity.Status;
    }

    /// <inheritdoc />
    public async Task ApproveAsync(string authReqId, Guid userId, CancellationToken ct)
    {
        CibaAuthRequest? entity = await _db.CibaAuthRequests
            .FirstOrDefaultAsync(r => r.AuthReqId == authReqId, ct);

        if (entity is null)
        {
            _logger.LogWarning("CIBA approve failed: auth_req_id not found");
            throw new InvalidOperationException("CIBA request not found.");
        }

        if (entity.Status != CibaRequestStatus.Pending)
        {
            _logger.LogWarning(
                "CIBA approve failed: request {AuthReqId} is in status {Status}, expected Pending",
                authReqId, entity.Status);
            throw new InvalidOperationException(
                $"Cannot approve a CIBA request in status '{entity.Status}'. Only Pending requests can be approved.");
        }

        entity.Status = CibaRequestStatus.Approved;
        entity.UserId = userId;
        entity.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        _logger.LogInformation(
            "CIBA request approved: auth_req_id for user {UserId}",
            userId);

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.CibaRequestApproved,
            entity.TenantId == Guid.Empty ? null : entity.TenantId,
            ActorType.User,
            userId.ToString(),
            "CibaAuthRequest",
            entity.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["auth_req_id"] = authReqId,
                ["client_id"] = entity.ClientId.ToString()
            }
        ), ct);
    }

    /// <inheritdoc />
    public async Task DenyAsync(string authReqId, CancellationToken ct)
    {
        CibaAuthRequest? entity = await _db.CibaAuthRequests
            .FirstOrDefaultAsync(r => r.AuthReqId == authReqId, ct);

        if (entity is null)
        {
            _logger.LogWarning("CIBA deny failed: auth_req_id not found");
            throw new InvalidOperationException("CIBA request not found.");
        }

        if (entity.Status != CibaRequestStatus.Pending)
        {
            _logger.LogWarning(
                "CIBA deny failed: request {AuthReqId} is in status {Status}, expected Pending",
                authReqId, entity.Status);
            throw new InvalidOperationException(
                $"Cannot deny a CIBA request in status '{entity.Status}'. Only Pending requests can be denied.");
        }

        entity.Status = CibaRequestStatus.Denied;
        entity.UpdatedAt = DateTimeOffset.UtcNow;

        await _db.SaveChangesAsync(ct);

        _logger.LogInformation("CIBA request denied: auth_req_id");

        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            EventType.CibaRequestDenied,
            entity.TenantId == Guid.Empty ? null : entity.TenantId,
            ActorType.System,
            null,
            "CibaAuthRequest",
            entity.Id.ToString(),
            DateTimeOffset.UtcNow,
            null,
            new Dictionary<string, object>
            {
                ["auth_req_id"] = authReqId,
                ["client_id"] = entity.ClientId.ToString()
            }
        ), ct);
    }

    /// <inheritdoc />
    public async Task<CibaAuthRequest?> ConsumeAsync(string authReqId, CancellationToken ct)
    {
        // Use optimistic concurrency: load the entity, check it is Approved,
        // transition to Consumed, and save. If another thread consumed it first,
        // the SaveChanges call will throw DbUpdateConcurrencyException, which we
        // catch and return null to indicate the race was lost.
        CibaAuthRequest? entity = await _db.CibaAuthRequests
            .FirstOrDefaultAsync(r => r.AuthReqId == authReqId, ct);

        if (entity is null)
        {
            _logger.LogDebug("CIBA consume: auth_req_id not found");
            return null;
        }

        if (entity.Status != CibaRequestStatus.Approved)
        {
            _logger.LogDebug(
                "CIBA consume: request is in status {Status}, not Approved",
                entity.Status);
            return null;
        }

        // Check expiry even for approved requests.
        if (entity.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            _logger.LogDebug("CIBA consume: request has expired");
            return null;
        }

        entity.Status = CibaRequestStatus.Consumed;
        entity.UpdatedAt = DateTimeOffset.UtcNow;

        try
        {
            await _db.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            // Another thread consumed this request first.
            _logger.LogInformation("CIBA consume: optimistic concurrency conflict, request already consumed");
            return null;
        }

        _logger.LogInformation("CIBA request consumed for token issuance: client {ClientId}", entity.ClientId);
        return entity;
    }
}
