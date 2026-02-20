using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Validates client certificates presented during mutual TLS (mTLS) authentication
/// and maps them to Gatekeeper users or OAuth clients.
/// </summary>
public interface ICertificateAuthService
{
    /// <summary>
    /// Parses and validates a raw certificate against the tenant's trust store.
    /// Checks expiry, trust chain, revocation, and active status.
    /// </summary>
    /// <param name="certificateBytes">The DER-encoded X.509 certificate bytes.</param>
    /// <param name="tenantId">The tenant whose trust store is consulted.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// A <see cref="CertificateAuthResult"/> with validation status, parsed fields,
    /// and any resolved identity.
    /// </returns>
    Task<CertificateAuthResult> ValidateClientCertificateAsync(
        byte[] certificateBytes,
        Guid tenantId,
        CancellationToken ct);

    /// <summary>
    /// Maps a certificate thumbprint to a Gatekeeper user by looking up
    /// the registered user–certificate binding for the given tenant.
    /// </summary>
    /// <param name="thumbprint">The SHA-1 hex thumbprint of the validated certificate.</param>
    /// <param name="tenantId">The tenant context to scope the lookup.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The matched user's <see cref="Guid"/>, or <c>null</c> if no binding exists.</returns>
    Task<Guid?> MapCertificateToUserAsync(
        string thumbprint,
        Guid tenantId,
        CancellationToken ct);

    /// <summary>
    /// Maps a certificate thumbprint to an OAuth client by looking up
    /// the registered client–certificate binding for the given tenant.
    /// </summary>
    /// <param name="thumbprint">The SHA-1 hex thumbprint of the validated certificate.</param>
    /// <param name="tenantId">The tenant context to scope the lookup.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The matched client's <see cref="Guid"/>, or <c>null</c> if no binding exists.</returns>
    Task<Guid?> MapCertificateToClientAsync(
        string thumbprint,
        Guid tenantId,
        CancellationToken ct);
}
