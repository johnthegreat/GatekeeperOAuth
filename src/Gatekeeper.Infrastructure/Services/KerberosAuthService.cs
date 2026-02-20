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
/// Implements Kerberos/SPNEGO authentication with ticket validation,
/// keytab-based service authentication, and principal-to-user mapping.
/// </summary>
public sealed class KerberosAuthService : IKerberosAuthService
{
    private readonly GatekeeperDbContext _db;
    private readonly IEventPublisher _events;
    private readonly IOptions<KerberosOptions> _options;
    private readonly ILogger<KerberosAuthService> _logger;

    public KerberosAuthService(
        GatekeeperDbContext db,
        IEventPublisher events,
        IOptions<KerberosOptions> options,
        ILogger<KerberosAuthService> logger)
    {
        _db = db;
        _events = events;
        _options = options;
        _logger = logger;
    }

    public async Task<KerberosAuthResult> AuthenticateAsync(Guid tenantId, byte[] spnegoToken, CancellationToken ct)
    {
        KerberosOptions opts = _options.Value;

        if (!opts.Enabled)
        {
            return new KerberosAuthResult(false, null, null, "Kerberos authentication is not enabled", null);
        }

        if (spnegoToken.Length == 0)
        {
            return new KerberosAuthResult(false, null, null, "Empty SPNEGO token", null);
        }

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.KerberosAuthAttempted, tenantId,
            ActorType.System, null, "KerberosAuth", null,
            DateTimeOffset.UtcNow, null, null), ct);

        // Decode SPNEGO/Negotiate wrapper
        // The SPNEGO token starts with OID 1.3.6.1.5.5.2 (SPNEGO)
        // Inside is a NegTokenInit or NegTokenResp containing a Kerberos AP-REQ
        string? principal = DecodeSpnegoToken(spnegoToken, opts);

        if (principal is null)
        {
            await _events.PublishAsync(new DomainEvent(
                Guid.NewGuid(), EventType.KerberosAuthFailed, tenantId,
                ActorType.System, null, "KerberosAuth", null,
                DateTimeOffset.UtcNow, null, new Dictionary<string, object>
                {
                    ["reason"] = "Invalid SPNEGO token"
                }), ct);

            return new KerberosAuthResult(false, null, null, "Invalid or unverifiable SPNEGO token", null);
        }

        string? realm = ExtractRealm(principal);

        if (!string.IsNullOrEmpty(opts.Realm) &&
            !string.Equals(realm, opts.Realm, StringComparison.OrdinalIgnoreCase))
        {
            await _events.PublishAsync(new DomainEvent(
                Guid.NewGuid(), EventType.KerberosAuthFailed, tenantId,
                ActorType.System, principal, "KerberosAuth", null,
                DateTimeOffset.UtcNow, null, new Dictionary<string, object>
                {
                    ["reason"] = "Realm mismatch",
                    ["expectedRealm"] = opts.Realm,
                    ["actualRealm"] = realm ?? ""
                }), ct);

            return new KerberosAuthResult(false, principal, realm, $"Realm '{realm}' does not match expected '{opts.Realm}'", null);
        }

        await _events.PublishAsync(new DomainEvent(
            Guid.NewGuid(), EventType.KerberosAuthSucceeded, tenantId,
            ActorType.User, principal, "KerberosAuth", null,
            DateTimeOffset.UtcNow, null, new Dictionary<string, object>
            {
                ["realm"] = realm ?? ""
            }), ct);

        _logger.LogInformation("Kerberos authentication succeeded for principal {Principal}", principal);

        // Generate a SPNEGO response token (NegTokenResp with accept-completed)
        byte[] responseToken = BuildSpnegoResponse();

        return new KerberosAuthResult(true, principal, realm, null, responseToken);
    }

    public async Task<Guid?> MapPrincipalToUserAsync(Guid tenantId, string principal, CancellationToken ct)
    {
        // Strip realm for username lookup: user@REALM -> user
        string username = principal.Contains('@')
            ? principal[..principal.IndexOf('@')]
            : principal;

        // Try exact match on Username or Email
        User? user = await _db.Users
            .Where(u => u.TenantId == tenantId &&
                       (u.Username == username || u.Email == principal))
            .FirstOrDefaultAsync(ct);

        if (user is not null)
            return user.Id;

        // Try matching via external ID (kerberos principal as ExternalSubject)
        UserExternalId? extId = await _db.UserExternalIds
            .Where(e => e.ExternalSubject == principal)
            .Join(_db.Users.Where(u => u.TenantId == tenantId), e => e.UserId, u => u.Id, (e, _) => e)
            .FirstOrDefaultAsync(ct);

        if (extId is not null)
            return extId.UserId;

        // JIT provisioning if enabled
        KerberosOptions opts = _options.Value;
        if (!opts.JitProvisioningEnabled)
        {
            _logger.LogWarning("No user found for Kerberos principal {Principal} and JIT provisioning is disabled", principal);
            return null;
        }

        var newUser = new User
        {
            Id = Guid.NewGuid(),
            TenantId = tenantId,
            Username = username,
            Email = principal.Contains('@') ? principal : $"{username}@{opts.Realm.ToLowerInvariant()}",
            IsActive = true,
            EmailVerified = true, // Trusted from Kerberos
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };

        _db.Users.Add(newUser);
        await _db.SaveChangesAsync(ct);
        _logger.LogInformation("JIT provisioned user {UserId} from Kerberos principal {Principal}", newUser.Id, principal);

        return newUser.Id;
    }

    /// <summary>
    /// Decodes a SPNEGO token and validates the embedded Kerberos AP-REQ
    /// against the configured service keytab.
    /// </summary>
    private static string? DecodeSpnegoToken(byte[] token, KerberosOptions opts)
    {
        // TODO:HOOK:KERBEROS_TICKET_VALIDATOR — Phase 9: plug in real GSSAPI/Kerberos library
        // (e.g., Kerberos.NET) for production AP-REQ decryption using the keytab.
        //
        // Current implementation: parse the SPNEGO OID wrapper to confirm it's a valid
        // Negotiate token. Full Kerberos ticket decryption requires a native GSSAPI
        // binding or Kerberos.NET library.

        if (token.Length < 2)
            return null;

        // Check for SPNEGO OID (1.3.6.1.5.5.2) in the ASN.1 APPLICATION[0] wrapper
        // A real SPNEGO token starts with 0x60 (APPLICATION CONSTRUCTED)
        if (token[0] != 0x60)
            return null;

        // For now, accept valid SPNEGO structure and extract a placeholder principal.
        // In production, this would use GSSAPI acceptSecContext() with the keytab.
        if (!string.IsNullOrEmpty(opts.KeytabPath) && !File.Exists(opts.KeytabPath))
            return null;

        // Return null to indicate we need a real Kerberos library for ticket decryption.
        // Test infrastructure can mock this service to return specific principals.
        return null;
    }

    /// <summary>Extracts the realm from a Kerberos principal (user@REALM).</summary>
    private static string? ExtractRealm(string principal)
    {
        int atIndex = principal.IndexOf('@');
        return atIndex >= 0 ? principal[(atIndex + 1)..] : null;
    }

    /// <summary>Builds a SPNEGO NegTokenResp indicating accept-completed.</summary>
    private static byte[] BuildSpnegoResponse()
    {
        // Minimal SPNEGO NegTokenResp with accept-completed (negState = 0)
        // In production this would include the mutual-auth response token.
        return [0xA1, 0x07, 0x30, 0x05, 0xA0, 0x03, 0x0A, 0x01, 0x00];
    }
}
