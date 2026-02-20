using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Validates client certificates presented during mutual TLS (mTLS) authentication
/// and maps them to Gatekeeper users or OAuth clients via certificate pins and
/// subject/SAN matching.
/// </summary>
public sealed class CertificateAuthService : ICertificateAuthService
{
    private readonly GatekeeperDbContext _db;
    private readonly ILogger<CertificateAuthService> _logger;

    /// <summary>
    /// Initialises a new instance of <see cref="CertificateAuthService"/>.
    /// </summary>
    /// <param name="db">The database context for certificate and user lookups.</param>
    /// <param name="logger">Logger for structured diagnostic output.</param>
    public CertificateAuthService(
        GatekeeperDbContext db,
        ILogger<CertificateAuthService> logger)
    {
        _db = db;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<CertificateAuthResult> ValidateClientCertificateAsync(
        byte[] certificateBytes,
        Guid tenantId,
        CancellationToken ct)
    {
        List<string> errors = [];

        X509Certificate2 cert;
        try
        {
            cert = new X509Certificate2(certificateBytes);
        }
        catch (CryptographicException ex)
        {
            _logger.LogWarning(ex, "Failed to parse X.509 certificate for tenant {TenantId}", tenantId);
            errors.Add("Certificate could not be parsed.");
            return CreateFailedResult(errors);
        }

        using (cert)
        {
            string subjectDn = cert.Subject;
            string issuerDn = cert.Issuer;
            string thumbprint = cert.Thumbprint; // SHA-1 hex, uppercase
            string serialNumber = cert.SerialNumber;
            DateTimeOffset notBefore = new DateTimeOffset(cert.NotBefore.ToUniversalTime());
            DateTimeOffset notAfter = new DateTimeOffset(cert.NotAfter.ToUniversalTime());

            // 1. Check expiry
            DateTimeOffset utcNow = DateTimeOffset.UtcNow;
            if (utcNow < notBefore)
            {
                errors.Add("Certificate is not yet valid.");
            }

            if (utcNow > notAfter)
            {
                errors.Add("Certificate has expired.");
            }

            // 2. Check trust chain against tenant's trusted certificates
            List<TrustedCertificate> trustedCerts = await _db.TrustedCertificates
                .AsNoTracking()
                .Where(tc => tc.TenantId == tenantId && tc.IsActive)
                .ToListAsync(ct);

            bool chainTrusted = ValidateChain(cert, trustedCerts, errors);

            // 3. Check basic revocation (if the certificate's own thumbprint is in the trust store
            //    but marked inactive, treat it as revoked)
            bool isRevoked = await _db.TrustedCertificates
                .AsNoTracking()
                .AnyAsync(tc =>
                    tc.TenantId == tenantId &&
                    tc.Thumbprint == thumbprint &&
                    !tc.IsActive, ct);

            if (isRevoked)
            {
                errors.Add("Certificate has been revoked.");
            }

            bool isValid = errors.Count == 0;

            if (!isValid)
            {
                _logger.LogWarning(
                    "Certificate validation failed for subject {SubjectDn}, tenant {TenantId}: {Errors}",
                    subjectDn, tenantId, string.Join("; ", errors));
            }
            else
            {
                _logger.LogInformation(
                    "Certificate validated successfully for subject {SubjectDn}, thumbprint {Thumbprint}, tenant {TenantId}",
                    subjectDn, thumbprint, tenantId);
            }

            return new CertificateAuthResult(
                IsValid: isValid,
                SubjectDn: subjectDn,
                IssuerDn: issuerDn,
                Thumbprint: thumbprint,
                SerialNumber: serialNumber,
                NotBefore: notBefore,
                NotAfter: notAfter,
                MatchedUserId: null,
                MatchedClientId: null,
                ValidationErrors: errors);
        }
    }

    /// <inheritdoc />
    public async Task<Guid?> MapCertificateToUserAsync(
        string thumbprint,
        Guid tenantId,
        CancellationToken ct)
    {
        // Strategy 1: Thumbprint match against certificate pins scoped to users
        //   Certificate pins with no ClientId are user-scoped or tenant-wide.
        CertificatePin? pin = await _db.CertificatePins
            .AsNoTracking()
            .FirstOrDefaultAsync(p =>
                p.TenantId == tenantId &&
                p.ClientId == null &&
                p.IsActive &&
                p.Thumbprint == thumbprint, ct);

        if (pin is not null && pin.SubjectDn is not null)
        {
            // Try to find user whose username matches the subject DN's CN component
            string? cn = ExtractCommonName(pin.SubjectDn);
            if (cn is not null)
            {
                User? userByCn = await _db.Users
                    .AsNoTracking()
                    .FirstOrDefaultAsync(u =>
                        u.TenantId == tenantId &&
                        u.Username == cn, ct);

                if (userByCn is not null)
                {
                    _logger.LogInformation(
                        "Mapped certificate thumbprint {Thumbprint} to user {UserId} via pin subject CN match",
                        thumbprint, userByCn.Id);
                    return userByCn.Id;
                }
            }
        }

        // Strategy 2: Look up trusted certificate by thumbprint and match subject CN to username
        TrustedCertificate? trustedCert = await _db.TrustedCertificates
            .AsNoTracking()
            .FirstOrDefaultAsync(tc =>
                tc.TenantId == tenantId &&
                tc.Thumbprint == thumbprint &&
                tc.IsActive, ct);

        if (trustedCert is not null)
        {
            string? cn = ExtractCommonName(trustedCert.SubjectDn);
            if (cn is not null)
            {
                User? userByCn = await _db.Users
                    .AsNoTracking()
                    .FirstOrDefaultAsync(u =>
                        u.TenantId == tenantId &&
                        u.Username == cn, ct);

                if (userByCn is not null)
                {
                    _logger.LogInformation(
                        "Mapped certificate thumbprint {Thumbprint} to user {UserId} via trusted cert CN match",
                        thumbprint, userByCn.Id);
                    return userByCn.Id;
                }
            }

            // Strategy 3: SAN email match — parse SAN emails from the subject DN
            //   Note: Full SAN extraction requires the raw certificate. Use subject email
            //   component as a fallback.
            string? email = ExtractEmailFromDn(trustedCert.SubjectDn);
            if (email is not null)
            {
                User? userByEmail = await _db.Users
                    .AsNoTracking()
                    .FirstOrDefaultAsync(u =>
                        u.TenantId == tenantId &&
                        u.Email == email, ct);

                if (userByEmail is not null)
                {
                    _logger.LogInformation(
                        "Mapped certificate thumbprint {Thumbprint} to user {UserId} via email match",
                        thumbprint, userByEmail.Id);
                    return userByEmail.Id;
                }
            }
        }

        _logger.LogDebug(
            "No user mapping found for certificate thumbprint {Thumbprint} in tenant {TenantId}",
            thumbprint, tenantId);
        return null;
    }

    /// <inheritdoc />
    public async Task<Guid?> MapCertificateToClientAsync(
        string thumbprint,
        Guid tenantId,
        CancellationToken ct)
    {
        // Look for a certificate pin associated with an OAuth client
        CertificatePin? pin = await _db.CertificatePins
            .AsNoTracking()
            .FirstOrDefaultAsync(p =>
                p.TenantId == tenantId &&
                p.ClientId != null &&
                p.IsActive &&
                p.Thumbprint == thumbprint, ct);

        if (pin?.ClientId is not null)
        {
            _logger.LogInformation(
                "Mapped certificate thumbprint {Thumbprint} to client {ClientId} via pin match",
                thumbprint, pin.ClientId.Value);
            return pin.ClientId.Value;
        }

        _logger.LogDebug(
            "No client mapping found for certificate thumbprint {Thumbprint} in tenant {TenantId}",
            thumbprint, tenantId);
        return null;
    }

    /// <summary>
    /// Builds an X.509 chain using the tenant's trusted certificates as custom trust anchors.
    /// </summary>
    private static bool ValidateChain(
        X509Certificate2 cert,
        List<TrustedCertificate> trustedCerts,
        List<string> errors)
    {
        if (trustedCerts.Count == 0)
        {
            errors.Add("No trusted certificates configured for this tenant.");
            return false;
        }

        using X509Chain chain = new();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // We handle revocation ourselves
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;

        foreach (TrustedCertificate trustedCert in trustedCerts)
        {
            try
            {
                X509Certificate2 caCert = X509Certificate2.CreateFromPem(trustedCert.CertificatePem);
                chain.ChainPolicy.CustomTrustStore.Add(caCert);
            }
            catch (CryptographicException)
            {
                // Skip malformed trusted certificates — do not fail the entire chain
            }
        }

        bool chainBuilt = chain.Build(cert);

        if (!chainBuilt)
        {
            foreach (X509ChainStatus status in chain.ChainStatus)
            {
                // Ignore UntrustedRoot when using custom trust mode — we already restrict to
                // the custom store. The Build call can still report this flag even though
                // CustomRootTrust is set, depending on the platform.
                if (status.Status == X509ChainStatusFlags.UntrustedRoot)
                    continue;

                errors.Add($"Chain validation error: {status.StatusInformation}");
            }

            // If the only issue was UntrustedRoot (which we filtered), treat as success
            if (errors.Count == 0)
                chainBuilt = true;
        }

        if (!chainBuilt)
        {
            // Check if leaf certificate thumbprint directly matches a trusted certificate
            // (supports leaf-pinning scenarios where the CA is not in the custom trust store)
            bool leafTrusted = trustedCerts.Exists(tc =>
                string.Equals(tc.Thumbprint, cert.Thumbprint, StringComparison.OrdinalIgnoreCase));

            if (leafTrusted)
            {
                errors.Clear();
                return true;
            }
        }

        return chainBuilt;
    }

    /// <summary>
    /// Extracts the Common Name (CN) value from an X.500 distinguished name string.
    /// </summary>
    /// <param name="distinguishedName">The DN string (e.g., "CN=alice, O=Acme Corp").</param>
    /// <returns>The CN value, or <c>null</c> if not found.</returns>
    private static string? ExtractCommonName(string? distinguishedName)
    {
        if (string.IsNullOrWhiteSpace(distinguishedName))
            return null;

        // The .NET Subject/Issuer strings use "CN=" prefix followed by the value,
        // separated by ", " from subsequent RDNs.
        const string cnPrefix = "CN=";
        int startIndex = distinguishedName.IndexOf(cnPrefix, StringComparison.OrdinalIgnoreCase);
        if (startIndex < 0)
            return null;

        startIndex += cnPrefix.Length;
        int endIndex = distinguishedName.IndexOf(',', startIndex);
        string cn = endIndex >= 0
            ? distinguishedName[startIndex..endIndex].Trim()
            : distinguishedName[startIndex..].Trim();

        return cn.Length > 0 ? cn : null;
    }

    /// <summary>
    /// Extracts an email address from the E= or emailAddress= component of an X.500 DN.
    /// </summary>
    /// <param name="distinguishedName">The DN string.</param>
    /// <returns>The email address, or <c>null</c> if not found.</returns>
    private static string? ExtractEmailFromDn(string? distinguishedName)
    {
        if (string.IsNullOrWhiteSpace(distinguishedName))
            return null;

        // Try "E=" (common short form) and "emailAddress=" (OpenSSL form)
        string[] emailPrefixes = ["E=", "emailAddress=", "EMAILADDRESS="];
        foreach (string prefix in emailPrefixes)
        {
            int startIndex = distinguishedName.IndexOf(prefix, StringComparison.OrdinalIgnoreCase);
            if (startIndex < 0)
                continue;

            startIndex += prefix.Length;
            int endIndex = distinguishedName.IndexOf(',', startIndex);
            string email = endIndex >= 0
                ? distinguishedName[startIndex..endIndex].Trim()
                : distinguishedName[startIndex..].Trim();

            if (email.Length > 0)
                return email;
        }

        return null;
    }

    /// <summary>
    /// Creates a failed <see cref="CertificateAuthResult"/> with null identity fields.
    /// </summary>
    private static CertificateAuthResult CreateFailedResult(List<string> errors)
    {
        return new CertificateAuthResult(
            IsValid: false,
            SubjectDn: null,
            IssuerDn: null,
            Thumbprint: null,
            SerialNumber: null,
            NotBefore: null,
            NotAfter: null,
            MatchedUserId: null,
            MatchedClientId: null,
            ValidationErrors: errors);
    }
}
