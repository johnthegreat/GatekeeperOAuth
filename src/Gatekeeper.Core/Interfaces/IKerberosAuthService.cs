namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Provides Kerberos/SPNEGO authentication support including ticket validation
/// and principal-to-user mapping.
/// </summary>
public interface IKerberosAuthService
{
    /// <summary>
    /// Validates a SPNEGO token (base64-encoded Negotiate blob) and returns
    /// the authenticated Kerberos principal.
    /// </summary>
    Task<KerberosAuthResult> AuthenticateAsync(Guid tenantId, byte[] spnegoToken, CancellationToken ct);

    /// <summary>
    /// Maps a Kerberos principal (e.g. user@REALM) to a local user account.
    /// Creates a new user via JIT provisioning if enabled and no match is found.
    /// </summary>
    Task<Guid?> MapPrincipalToUserAsync(Guid tenantId, string principal, CancellationToken ct);
}

/// <summary>Result of Kerberos SPNEGO token validation.</summary>
public sealed record KerberosAuthResult(
    bool Success,
    string? Principal,
    string? Realm,
    string? Error,
    byte[]? ResponseToken);
