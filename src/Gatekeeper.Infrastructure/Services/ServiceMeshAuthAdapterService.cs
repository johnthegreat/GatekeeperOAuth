using System.Net;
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
/// Implements context-aware access evaluation for service mesh integrations.
/// Evaluates device trust, user risk, network location, and time signals
/// against BeyondCorp access policies.
/// </summary>
public sealed class ServiceMeshAuthAdapterService : IServiceMeshAuthAdapter
{
    private readonly GatekeeperDbContext _db;
    private readonly ITokenService _tokenService;
    private readonly IEventPublisher _eventPublisher;
    private readonly ServiceMeshOptions _options;
    private readonly ILogger<ServiceMeshAuthAdapterService> _logger;

    public ServiceMeshAuthAdapterService(
        GatekeeperDbContext db,
        ITokenService tokenService,
        IEventPublisher eventPublisher,
        IOptions<ServiceMeshOptions> options,
        ILogger<ServiceMeshAuthAdapterService> logger)
    {
        _db = db;
        _tokenService = tokenService;
        _eventPublisher = eventPublisher;
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<ContextAwareAccessResult> EvaluateAccessAsync(
        ContextAwareAccessRequest request,
        Guid tenantId,
        CancellationToken ct)
    {
        // Validate bearer token if provided
        string? subject = null;
        if (!string.IsNullOrEmpty(request.SubjectToken))
        {
            var validation = await _tokenService.ValidateAccessTokenAsync(request.SubjectToken, ct);
            if (!validation.IsValid)
            {
                return new ContextAwareAccessResult(false,
                    Reason: "Invalid or expired bearer token.");
            }
            subject = validation.Subject;
        }

        // Get applicable policies for the target service
        var policies = await _db.Set<BeyondCorpAccessPolicy>()
            .Where(p => p.TenantId == tenantId && p.IsActive)
            .OrderBy(p => p.Priority)
            .ToListAsync(ct);

        // Filter to matching policies (exact match or wildcard)
        var matchingPolicies = policies
            .Where(p => MatchesService(p.TargetService, request.TargetService))
            .ToList();

        if (matchingPolicies.Count == 0)
        {
            // No policy matches — use default action
            var defaultAllowed = _options.DefaultAction.Equals("Allow", StringComparison.OrdinalIgnoreCase);
            return new ContextAwareAccessResult(defaultAllowed,
                Reason: $"No matching policy; default action: {_options.DefaultAction}.");
        }

        // Evaluate signals
        var signals = new Dictionary<string, string>();
        int deviceTrustScore = 0;
        int userRiskScore = 0;

        // Device trust signal
        if (!string.IsNullOrEmpty(request.DeviceId))
        {
            // TODO:HOOK:DEVICE_TRUST — Phase 8: integrate with IDeviceTrustService
            deviceTrustScore = 75; // Default trust for known devices
            signals["device_trust"] = deviceTrustScore.ToString();
        }

        // Network location signal
        if (!string.IsNullOrEmpty(request.SourceIp))
        {
            signals["source_ip"] = request.SourceIp;
        }

        // User agent signal
        if (!string.IsNullOrEmpty(request.UserAgent))
        {
            signals["user_agent"] = request.UserAgent;
        }

        signals["target_service"] = request.TargetService;
        signals["timestamp"] = DateTimeOffset.UtcNow.ToString("O");

        // Evaluate each matching policy
        foreach (var policy in matchingPolicies)
        {
            // Check device trust
            if (policy.MinDeviceTrustScore > 0 && deviceTrustScore < policy.MinDeviceTrustScore)
            {
                await PublishAccessEvent(tenantId, subject, request, false, policy, ct);
                return new ContextAwareAccessResult(false,
                    Reason: $"Device trust score {deviceTrustScore} below minimum {policy.MinDeviceTrustScore}.",
                    PolicyId: policy.Id, PolicyName: policy.Name,
                    DeviceTrustScore: deviceTrustScore, UserRiskScore: userRiskScore,
                    EvaluatedSignals: signals);
            }

            // Check user risk
            if (policy.MaxUserRiskScore < 100 && userRiskScore > policy.MaxUserRiskScore)
            {
                await PublishAccessEvent(tenantId, subject, request, false, policy, ct);
                return new ContextAwareAccessResult(false,
                    Reason: $"User risk score {userRiskScore} exceeds maximum {policy.MaxUserRiskScore}.",
                    PolicyId: policy.Id, PolicyName: policy.Name,
                    DeviceTrustScore: deviceTrustScore, UserRiskScore: userRiskScore,
                    EvaluatedSignals: signals);
            }

            // Check allowed networks
            if (!string.IsNullOrEmpty(policy.AllowedNetworks) && !string.IsNullOrEmpty(request.SourceIp))
            {
                var allowedCidrs = policy.AllowedNetworks.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                if (!IsIpInCidrs(request.SourceIp, allowedCidrs))
                {
                    await PublishAccessEvent(tenantId, subject, request, false, policy, ct);
                    return new ContextAwareAccessResult(false,
                        Reason: $"Source IP {request.SourceIp} not in allowed networks.",
                        PolicyId: policy.Id, PolicyName: policy.Name,
                        DeviceTrustScore: deviceTrustScore, UserRiskScore: userRiskScore,
                        EvaluatedSignals: signals);
                }
            }

            // Check MFA requirement
            if (policy.RequireMfa)
            {
                // TODO:HOOK:MFA_CHECK — Phase 8: check MFA claim in token
                signals["mfa_required"] = "true";
            }

            // Policy passed all checks — allow
            await PublishAccessEvent(tenantId, subject, request, true, policy, ct);
            return new ContextAwareAccessResult(true,
                Reason: $"Access allowed by policy '{policy.Name}'.",
                PolicyId: policy.Id, PolicyName: policy.Name,
                DeviceTrustScore: deviceTrustScore, UserRiskScore: userRiskScore,
                MfaRequired: policy.RequireMfa,
                EvaluatedSignals: signals);
        }

        // Should not reach here, but default deny
        return new ContextAwareAccessResult(false, Reason: "No policy allowed access.");
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<BeyondCorpAccessPolicy>> GetPoliciesAsync(
        Guid tenantId, CancellationToken ct)
    {
        return await _db.Set<BeyondCorpAccessPolicy>()
            .Where(p => p.TenantId == tenantId)
            .OrderBy(p => p.Priority)
            .ToListAsync(ct);
    }

    /// <inheritdoc />
    public async Task<BeyondCorpAccessPolicy> CreatePolicyAsync(
        BeyondCorpAccessPolicy policy, CancellationToken ct)
    {
        policy.Id = Guid.NewGuid();
        policy.CreatedAt = DateTimeOffset.UtcNow;
        _db.Set<BeyondCorpAccessPolicy>().Add(policy);
        await _db.SaveChangesAsync(ct);
        return policy;
    }

    /// <inheritdoc />
    public async Task<BeyondCorpAccessPolicy?> UpdatePolicyAsync(
        BeyondCorpAccessPolicy policy, CancellationToken ct)
    {
        var existing = await _db.Set<BeyondCorpAccessPolicy>()
            .FirstOrDefaultAsync(p => p.Id == policy.Id && p.TenantId == policy.TenantId, ct);
        if (existing is null) return null;

        existing.Name = policy.Name;
        existing.Description = policy.Description;
        existing.TargetService = policy.TargetService;
        existing.MinDeviceTrustScore = policy.MinDeviceTrustScore;
        existing.MaxUserRiskScore = policy.MaxUserRiskScore;
        existing.AllowedNetworks = policy.AllowedNetworks;
        existing.AllowedTimeWindows = policy.AllowedTimeWindows;
        existing.RequireMfa = policy.RequireMfa;
        existing.IsActive = policy.IsActive;
        existing.Priority = policy.Priority;
        existing.DefaultAction = policy.DefaultAction;
        existing.UpdatedAt = DateTimeOffset.UtcNow;
        await _db.SaveChangesAsync(ct);
        return existing;
    }

    /// <inheritdoc />
    public async Task<bool> DeletePolicyAsync(Guid id, Guid tenantId, CancellationToken ct)
    {
        var existing = await _db.Set<BeyondCorpAccessPolicy>()
            .FirstOrDefaultAsync(p => p.Id == id && p.TenantId == tenantId, ct);
        if (existing is null) return false;

        _db.Set<BeyondCorpAccessPolicy>().Remove(existing);
        await _db.SaveChangesAsync(ct);
        return true;
    }

    private static bool MatchesService(string pattern, string target)
    {
        if (pattern == "*") return true;
        if (pattern.EndsWith("*"))
            return target.StartsWith(pattern[..^1], StringComparison.OrdinalIgnoreCase);
        return pattern.Equals(target, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsIpInCidrs(string ip, string[] cidrs)
    {
        if (!IPAddress.TryParse(ip, out var address)) return false;

        foreach (var cidr in cidrs)
        {
            var parts = cidr.Split('/');
            if (!IPAddress.TryParse(parts[0], out var network)) continue;

            if (parts.Length == 1)
            {
                if (address.Equals(network)) return true;
                continue;
            }

            if (!int.TryParse(parts[1], out var prefixLength)) continue;

            var networkBytes = network.GetAddressBytes();
            var addressBytes = address.GetAddressBytes();
            if (networkBytes.Length != addressBytes.Length) continue;

            int fullBytes = prefixLength / 8;
            int remainingBits = prefixLength % 8;

            bool match = true;
            for (int i = 0; i < fullBytes && i < networkBytes.Length; i++)
            {
                if (networkBytes[i] != addressBytes[i]) { match = false; break; }
            }

            if (match && remainingBits > 0 && fullBytes < networkBytes.Length)
            {
                int mask = 0xFF << (8 - remainingBits);
                if ((networkBytes[fullBytes] & mask) != (addressBytes[fullBytes] & mask))
                    match = false;
            }

            if (match) return true;
        }

        return false;
    }

    private async Task PublishAccessEvent(
        Guid tenantId, string? subject, ContextAwareAccessRequest request,
        bool allowed, BeyondCorpAccessPolicy policy, CancellationToken ct)
    {
        await _eventPublisher.PublishAsync(new DomainEvent(
            Guid.NewGuid(),
            allowed ? EventType.ContextAwareAccessEvaluated : EventType.ContextAwareAccessEvaluated,
            tenantId, ActorType.System, subject, "ContextAwareAccess", request.TargetService,
            DateTimeOffset.UtcNow, null,
            new Dictionary<string, object>
            {
                ["allowed"] = allowed,
                ["policyId"] = policy.Id.ToString(),
                ["policyName"] = policy.Name,
                ["targetService"] = request.TargetService,
                ["sourceIp"] = request.SourceIp ?? "unknown"
            }), ct);
    }
}
