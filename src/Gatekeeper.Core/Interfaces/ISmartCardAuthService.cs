using System.Security.Cryptography.X509Certificates;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Handles Smart Card / PIV / CAC certificate-based authentication including
/// DoD EDIPI extraction, PIV OID validation, and real-time revocation checks.
/// </summary>
public interface ISmartCardAuthService
{
    /// <summary>
    /// Authenticates a user via a client X.509 certificate presented during TLS handshake.
    /// Validates PIV OIDs, checks revocation (OCSP/CRL), and maps to a user.
    /// </summary>
    Task<SmartCardAuthResult> AuthenticateAsync(Guid tenantId, X509Certificate2 clientCertificate, CancellationToken ct);

    /// <summary>
    /// Extracts the DoD EDIPI (Electronic Data Interchange Personal Identifier) from a CAC certificate subject.
    /// </summary>
    string? ExtractEdipi(X509Certificate2 certificate);

    /// <summary>
    /// Validates that the certificate contains the required PIV certificate OIDs
    /// (2.16.840.1.101.3.6.x policy OIDs).
    /// </summary>
    bool ValidatePivOids(X509Certificate2 certificate);
}

/// <summary>Result of Smart Card / PIV / CAC authentication.</summary>
public sealed record SmartCardAuthResult(
    bool Success,
    Guid? UserId,
    string? Edipi,
    string? CommonName,
    string? Error,
    bool RevocationCheckFailed);
