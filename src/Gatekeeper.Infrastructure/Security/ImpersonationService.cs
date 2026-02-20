using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Manages admin impersonation of users. Issues short-lived access tokens
/// with RFC 8693 §4.1 <c>act</c> claims and tracks impersonation sessions
/// for audit and revocation.
/// </summary>
public sealed class ImpersonationService : IImpersonationService
{
    /// <summary>Impersonation token lifetime in seconds (15 minutes).</summary>
    private const int ImpersonationTokenLifetimeSeconds = 900;

    private readonly GatekeeperDbContext _dbContext;
    private readonly ITokenService _tokenService;
    private readonly ITokenRevocationStore _tokenRevocationStore;
    private readonly ITenantProvider _tenantProvider;
    private readonly IEventPublisher _eventPublisher;
    private readonly ILogger<ImpersonationService> _logger;

    /// <summary>
    /// Initializes a new instance of <see cref="ImpersonationService"/>.
    /// </summary>
    public ImpersonationService(
        GatekeeperDbContext dbContext,
        ITokenService tokenService,
        ITokenRevocationStore tokenRevocationStore,
        ITenantProvider tenantProvider,
        IEventPublisher eventPublisher,
        ILogger<ImpersonationService> logger)
    {
        _dbContext = dbContext;
        _tokenService = tokenService;
        _tokenRevocationStore = tokenRevocationStore;
        _tenantProvider = tenantProvider;
        _eventPublisher = eventPublisher;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<ImpersonationResult> StartImpersonationAsync(
        Guid adminUserId,
        Guid targetUserId,
        string clientId,
        CancellationToken ct = default)
    {
        // Phase 1: The admin user ID is a well-known placeholder from API key auth.
        // A real User record may not exist for this ID, so we skip the admin existence
        // check. The AdminApiKeyMiddleware has already authenticated the caller.
        // TODO: In Phase 2+, validate admin user exists when admin auth uses real tokens.

        // Verify target user exists
        User? targetUser = await _dbContext.Users
            .AsNoTracking()
            .FirstOrDefaultAsync(u => u.Id == targetUserId, ct);

        if (targetUser is null)
        {
            throw new KeyNotFoundException("Target user not found.");
        }

        // Prevent self-impersonation
        if (adminUserId == targetUserId)
        {
            throw new InvalidOperationException("Cannot impersonate yourself.");
        }

        // Build additional claims per RFC 8693 §4.1
        // The "act" claim contains a JSON object with "sub" identifying the acting party
        var actClaim = new Dictionary<string, object>
        {
            ["sub"] = adminUserId.ToString()
        };

        var additionalClaims = new Dictionary<string, object>
        {
            ["act"] = actClaim,
            ["impersonated_by"] = adminUserId.ToString()
        };

        // Create access token with target user as subject
        string accessToken = await _tokenService.CreateAccessTokenAsync(
            subject: targetUserId.ToString(),
            clientId: clientId,
            scopes: new[] { "openid", "profile" },
            additionalClaims: additionalClaims,
            lifetimeSeconds: ImpersonationTokenLifetimeSeconds,
            ct: ct);

        // Hash the token for storage (SHA-256, never store plaintext)
        string tokenHash = ComputeSha256Hash(accessToken);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        DateTimeOffset expiresAt = now.AddSeconds(ImpersonationTokenLifetimeSeconds);
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        var session = new ImpersonationSession
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            AdminUserId = adminUserId,
            TargetUserId = targetUserId,
            ClientId = clientId,
            AccessTokenHash = tokenHash,
            IsActive = true,
            CreatedAt = now,
            ExpiresAt = expiresAt
        };

        _dbContext.Set<ImpersonationSession>().Add(session);
        await _dbContext.SaveChangesAsync(ct);

        _logger.LogInformation(
            "Impersonation session {SessionId} started: admin {AdminUserId} impersonating user {TargetUserId}",
            session.Id, adminUserId, targetUserId);

        // Publish domain event
        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.ImpersonationStarted,
            TenantId: tenantId,
            ActorType: ActorType.Admin,
            ActorId: adminUserId.ToString(),
            TargetType: "User",
            TargetId: targetUserId.ToString(),
            Timestamp: now,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["impersonation_session_id"] = session.Id.ToString(),
                ["client_id"] = clientId
            }
        ), ct);

        return new ImpersonationResult(
            AccessToken: accessToken,
            ExpiresAt: expiresAt,
            ImpersonationSessionId: session.Id);
    }

    /// <inheritdoc />
    public async Task RevokeImpersonationAsync(Guid impersonationSessionId, CancellationToken ct = default)
    {
        ImpersonationSession? session = await _dbContext.Set<ImpersonationSession>()
            .FirstOrDefaultAsync(s => s.Id == impersonationSessionId, ct);

        if (session is null)
        {
            throw new KeyNotFoundException("Impersonation session not found.");
        }

        if (!session.IsActive)
        {
            throw new InvalidOperationException("Impersonation session is already inactive.");
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;

        session.IsActive = false;
        session.RevokedAt = now;
        session.RevokedReason = "Manually revoked by admin.";
        session.EndedAt = now;

        await _dbContext.SaveChangesAsync(ct);

        // Revoke the associated access token via the token hash (use hash as JTI for revocation)
        await _tokenRevocationStore.RevokeAsync(
            session.AccessTokenHash,
            session.ExpiresAt,
            ct);

        _logger.LogInformation(
            "Impersonation session {SessionId} revoked: admin {AdminUserId} was impersonating user {TargetUserId}",
            session.Id, session.AdminUserId, session.TargetUserId);

        // Publish domain event
        Guid tenantId = _tenantProvider.GetCurrentTenantId() ?? Guid.Empty;

        await _eventPublisher.PublishAsync(new DomainEvent(
            Id: Guid.NewGuid(),
            EventType: EventType.ImpersonationRevoked,
            TenantId: tenantId,
            ActorType: ActorType.Admin,
            ActorId: session.AdminUserId.ToString(),
            TargetType: "User",
            TargetId: session.TargetUserId.ToString(),
            Timestamp: now,
            CorrelationId: null,
            Data: new Dictionary<string, object>
            {
                ["impersonation_session_id"] = session.Id.ToString(),
                ["revoked_reason"] = session.RevokedReason
            }
        ), ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<ImpersonationSession>> GetActiveSessionsAsync(CancellationToken ct = default)
    {
        return await _dbContext.Set<ImpersonationSession>()
            .AsNoTracking()
            .Where(s => s.IsActive)
            .OrderByDescending(s => s.CreatedAt)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<ImpersonationSession>> GetSessionHistoryAsync(
        int limit,
        int offset,
        CancellationToken ct = default)
    {
        return await _dbContext.Set<ImpersonationSession>()
            .AsNoTracking()
            .OrderByDescending(s => s.CreatedAt)
            .Skip(offset)
            .Take(limit)
            .ToListAsync(ct);
    }

    /// <summary>
    /// Computes a SHA-256 hash of the given input and returns it as a lowercase hex string.
    /// </summary>
    private static string ComputeSha256Hash(string input)
    {
        byte[] hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(hashBytes).ToLowerInvariant();
    }
}
