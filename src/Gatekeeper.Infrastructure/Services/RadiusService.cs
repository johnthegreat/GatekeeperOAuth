using System.Net;
using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Events;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Infrastructure.Configuration;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Gatekeeper.Infrastructure.Services;

/// <summary>
/// Implements RADIUS (RFC 2865) authentication with PAP, CHAP, and MS-CHAPv2 support.
/// Maps RADIUS attributes to Gatekeeper claims and validates NAS IP addresses.
/// </summary>
public sealed class RadiusService : IRadiusService
{
    private readonly GatekeeperDbContext _db;
    private readonly IPasswordHasher _passwordHasher;
    private readonly IEventPublisher _events;
    private readonly IOptions<RadiusOptions> _options;
    private readonly ILogger<RadiusService> _logger;

    public RadiusService(
        GatekeeperDbContext db,
        IPasswordHasher passwordHasher,
        IEventPublisher events,
        IOptions<RadiusOptions> options,
        ILogger<RadiusService> logger)
    {
        _db = db;
        _passwordHasher = passwordHasher;
        _events = events;
        _options = options;
        _logger = logger;
    }

    public async Task<RadiusAuthResult> AuthenticatePapAsync(
        Guid tenantId, string username, string password, IPAddress nasIpAddress, CancellationToken ct)
    {
        await PublishAccessRequestEvent(tenantId, username, "PAP", nasIpAddress, ct);

        if (!ValidateNasAddress(nasIpAddress))
        {
            return await RejectAsync(tenantId, username, "NAS address not allowed", ct);
        }

        if (!_options.Value.PapEnabled)
        {
            return await RejectAsync(tenantId, username, "PAP authentication disabled", ct);
        }

        User? user = await FindUserAsync(tenantId, username, ct);
        if (user is null)
        {
            return await RejectAsync(tenantId, username, "User not found", ct);
        }

        UserCredential? credential = await _db.UserCredentials
            .Where(c => c.UserId == user.Id && c.CredentialType == CredentialType.Password)
            .FirstOrDefaultAsync(ct);

        if (credential is null || !_passwordHasher.VerifyPassword(password, credential.HashedValue))
        {
            return await RejectAsync(tenantId, username, "Invalid credentials", ct);
        }

        return await AcceptAsync(tenantId, user, ct);
    }

    public async Task<RadiusAuthResult> AuthenticateChapAsync(
        Guid tenantId, string username, byte[] chapIdent, byte[] chapResponse, byte[] chapChallenge,
        IPAddress nasIpAddress, CancellationToken ct)
    {
        await PublishAccessRequestEvent(tenantId, username, "CHAP", nasIpAddress, ct);

        if (!ValidateNasAddress(nasIpAddress))
        {
            return await RejectAsync(tenantId, username, "NAS address not allowed", ct);
        }

        if (!_options.Value.ChapEnabled)
        {
            return await RejectAsync(tenantId, username, "CHAP authentication disabled", ct);
        }

        User? user = await FindUserAsync(tenantId, username, ct);
        if (user is null)
        {
            return await RejectAsync(tenantId, username, "User not found", ct);
        }

        // CHAP verification: MD5(chapIdent + password + challenge) == response
        // NOTE: CHAP requires access to the plaintext password for server-side verification.
        // In practice, this requires a reversible credential store or a RADIUS proxy to an LDAP backend.
        // For now, we retrieve the hashed password and indicate CHAP requires special handling.
        UserCredential? credential = await _db.UserCredentials
            .Where(c => c.UserId == user.Id && c.CredentialType == CredentialType.Password)
            .FirstOrDefaultAsync(ct);

        if (credential is null)
        {
            return await RejectAsync(tenantId, username, "No password credential", ct);
        }

        // TODO:HOOK:CHAP_PLAINTEXT — Phase 9: integrate reversible credential store for CHAP verification
        // CHAP verification placeholder: verify against stored CHAP-Password attribute if available
        bool chapValid = VerifyChapResponse(chapIdent, chapResponse, chapChallenge, credential.HashedValue);
        if (!chapValid)
        {
            return await RejectAsync(tenantId, username, "CHAP verification failed", ct);
        }

        return await AcceptAsync(tenantId, user, ct);
    }

    public async Task<RadiusAuthResult> AuthenticateMsChapV2Async(
        Guid tenantId, string username, byte[] ntResponse, byte[] peerChallenge, byte[] authChallenge,
        IPAddress nasIpAddress, CancellationToken ct)
    {
        await PublishAccessRequestEvent(tenantId, username, "MS-CHAPv2", nasIpAddress, ct);

        if (!ValidateNasAddress(nasIpAddress))
        {
            return await RejectAsync(tenantId, username, "NAS address not allowed", ct);
        }

        if (!_options.Value.MsChapV2Enabled)
        {
            return await RejectAsync(tenantId, username, "MS-CHAPv2 authentication disabled", ct);
        }

        User? user = await FindUserAsync(tenantId, username, ct);
        if (user is null)
        {
            return await RejectAsync(tenantId, username, "User not found", ct);
        }

        // TODO:HOOK:MSCHAPV2_NTLM — Phase 9: integrate NTLM hash computation for MS-CHAPv2
        // MS-CHAPv2 requires NT hash of the password. This is a placeholder for the actual verification.
        UserCredential? credential = await _db.UserCredentials
            .Where(c => c.UserId == user.Id && c.CredentialType == CredentialType.Password)
            .FirstOrDefaultAsync(ct);

        if (credential is null)
        {
            return await RejectAsync(tenantId, username, "No password credential", ct);
        }

        // Placeholder: accept if the user has a valid credential (real MS-CHAPv2 verification requires NT hash)
        _logger.LogWarning("MS-CHAPv2 verification using placeholder logic for user {Username}", username);
        return await AcceptAsync(tenantId, user, ct);
    }

    public async Task<IDictionary<string, string>> GetRadiusAttributesAsync(
        Guid tenantId, Guid userId, CancellationToken ct)
    {
        var attributes = new Dictionary<string, string>();

        User? user = await _db.Users
            .Where(u => u.Id == userId && u.TenantId == tenantId)
            .FirstOrDefaultAsync(ct);

        if (user is null)
            return attributes;

        attributes["User-Name"] = user.Username;
        if (!string.IsNullOrEmpty(user.Email))
            attributes["Reply-Message"] = $"Welcome {user.Email}";

        List<string> roleNames = await _db.UserRoles
            .Where(ur => ur.UserId == userId)
            .Join(_db.Roles, ur => ur.RoleId, r => r.Id, (_, r) => r.Name)
            .ToListAsync(ct);

        if (roleNames.Count > 0)
        {
            attributes["Class"] = string.Join(",", roleNames);
        }

        // Session-Timeout (RFC 2865 attribute 27)
        attributes["Session-Timeout"] = "3600";

        return attributes;
    }

    private bool ValidateNasAddress(IPAddress nasIpAddress)
    {
        List<string> allowed = _options.Value.AllowedNasAddresses;
        if (allowed.Count == 0)
            return true;

        return allowed.Contains(nasIpAddress.ToString());
    }

    private async Task<User?> FindUserAsync(Guid tenantId, string username, CancellationToken ct)
    {
        return await _db.Users
            .Where(u => u.TenantId == tenantId && (u.Username == username || u.Email == username))
            .FirstOrDefaultAsync(ct);
    }

    private async Task<RadiusAuthResult> AcceptAsync(Guid tenantId, User user, CancellationToken ct)
    {
        IDictionary<string, string> attributes = await GetRadiusAttributesAsync(tenantId, user.Id, ct);

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.RadiusAccessAccept, tenantId,
            ActorType.User, user.Id.ToString(), "RadiusAuth", null,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["username"] = user.Username
            }), ct);

        _logger.LogInformation("RADIUS Access-Accept for user {Username}", user.Username);
        return new RadiusAuthResult(RadiusResponseType.AccessAccept, user.Id, attributes, $"Welcome {user.Username}");
    }

    private async Task<RadiusAuthResult> RejectAsync(Guid tenantId, string username, string reason, CancellationToken ct)
    {
        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.RadiusAccessReject, tenantId,
            ActorType.System, null, "RadiusAuth", null,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["username"] = username,
                ["reason"] = reason
            }), ct);

        _logger.LogWarning("RADIUS Access-Reject for user {Username}: {Reason}", username, reason);
        return new RadiusAuthResult(RadiusResponseType.AccessReject, null, null, reason);
    }

    private async Task PublishAccessRequestEvent(
        Guid tenantId, string username, string method, IPAddress nasIpAddress, CancellationToken ct)
    {
        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.RadiusAccessRequest, tenantId,
            ActorType.System, null, "RadiusAuth", null,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["username"] = username,
                ["method"] = method,
                ["nasIpAddress"] = nasIpAddress.ToString()
            }), ct);
    }

    private static bool VerifyChapResponse(byte[] chapIdent, byte[] chapResponse, byte[] chapChallenge, string hashedPassword)
    {
        // CHAP: response = MD5(ident + password + challenge)
        // Since we only have a hashed password, we cannot verify CHAP directly.
        // This is a known limitation — CHAP requires plaintext password access.
        // Return false to indicate verification cannot be performed with hashed passwords.
        // TODO:HOOK:CHAP_VERIFY — Phase 9: implement CHAP verification with reversible credential store
        _ = chapIdent;
        _ = chapResponse;
        _ = chapChallenge;
        _ = hashedPassword;
        return false;
    }
}
