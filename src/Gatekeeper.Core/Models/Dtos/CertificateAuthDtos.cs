using System.Text.Json.Serialization;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// The result of validating a client certificate presented during mTLS authentication.
/// </summary>
/// <param name="IsValid">Indicates whether the certificate passed all validation checks.</param>
/// <param name="SubjectDn">The subject distinguished name extracted from the certificate.</param>
/// <param name="IssuerDn">The issuer distinguished name extracted from the certificate.</param>
/// <param name="Thumbprint">The SHA-1 hex thumbprint of the certificate.</param>
/// <param name="SerialNumber">The certificate serial number in hexadecimal form.</param>
/// <param name="NotBefore">The UTC timestamp from which the certificate is valid.</param>
/// <param name="NotAfter">The UTC timestamp after which the certificate is no longer valid.</param>
/// <param name="MatchedUserId">The user ID that was resolved from this certificate, if any.</param>
/// <param name="MatchedClientId">The OAuth client ID that was resolved from this certificate, if any.</param>
/// <param name="ValidationErrors">List of validation error messages when <paramref name="IsValid"/> is false.</param>
public sealed record CertificateAuthResult(
    bool IsValid,
    string? SubjectDn,
    string? IssuerDn,
    string? Thumbprint,
    string? SerialNumber,
    DateTimeOffset? NotBefore,
    DateTimeOffset? NotAfter,
    Guid? MatchedUserId,
    Guid? MatchedClientId,
    List<string> ValidationErrors
);

/// <summary>
/// Data transfer object used when creating or describing a certificate pin.
/// </summary>
/// <param name="Thumbprint">
/// The pin value — either the hex SHA-1 thumbprint or the base64 SHA-256 public-key hash,
/// depending on <paramref name="PinType"/>.
/// </param>
/// <param name="PinType">The pinning algorithm: <c>"sha256"</c> or <c>"thumbprint"</c>.</param>
/// <param name="SubjectDn">Optional subject DN filter; null means the pin applies to any subject.</param>
/// <param name="ClientId">Optional OAuth client scope; null means the pin applies tenant-wide.</param>
public sealed record CertificatePinDto(
    string Thumbprint,
    string PinType,
    string? SubjectDn,
    Guid? ClientId
);
