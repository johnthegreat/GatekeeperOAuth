using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Manages certificate pins for a tenant and validates presented certificates
/// against those pins to prevent certificate substitution attacks.
/// </summary>
public interface ICertificatePinningService
{
    /// <summary>
    /// Validates that the supplied certificate thumbprint matches an active pin
    /// registered for the given client and tenant.
    /// </summary>
    /// <param name="thumbprint">
    /// The thumbprint (SHA-1 hex or base64 SHA-256 public-key hash) of the presented certificate.
    /// </param>
    /// <param name="clientId">
    /// The OAuth client to check for client-scoped pins. When <c>null</c>,
    /// only tenant-wide pins are evaluated.
    /// </param>
    /// <param name="tenantId">The tenant whose pin registry is consulted.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// <c>true</c> if no pins are registered (fail-open for unregistered entities)
    /// or if at least one active pin matches; <c>false</c> if pins exist but none match.
    /// </returns>
    Task<bool> ValidatePinAsync(
        string thumbprint,
        Guid? clientId,
        Guid tenantId,
        CancellationToken ct);

    /// <summary>
    /// Registers a new certificate pin for the given tenant.
    /// </summary>
    /// <param name="pin">The pin details to persist.</param>
    /// <param name="tenantId">The tenant that owns this pin.</param>
    /// <param name="ct">Cancellation token.</param>
    Task AddPinAsync(
        CertificatePinDto pin,
        Guid tenantId,
        CancellationToken ct);

    /// <summary>
    /// Removes a certificate pin by its identifier.
    /// </summary>
    /// <param name="pinId">The unique identifier of the pin to remove.</param>
    /// <param name="ct">Cancellation token.</param>
    Task RemovePinAsync(Guid pinId, CancellationToken ct);
}
