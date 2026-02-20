using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Validates software_statement JWTs per RFC 7591 section 2.3.
/// Resolves the issuer's JWKS, verifies the JWT signature, and extracts metadata claims.
/// </summary>
public interface ISoftwareStatementValidator
{
    /// <summary>
    /// Validates a software_statement JWT.
    /// Verifies the signature against the issuer's public key set (JWKS) and extracts metadata claims.
    /// </summary>
    /// <param name="softwareStatement">The compact-serialized JWT software statement.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// The validated claims extracted from the software statement,
    /// or <c>null</c> if validation fails (untrusted issuer, invalid signature, expired, etc.).
    /// </returns>
    Task<SoftwareStatementClaims?> ValidateAsync(string softwareStatement, CancellationToken ct = default);
}
