using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Validates DPoP (Demonstrating Proof of Possession) proof JWTs per RFC 9449.
/// </summary>
public interface IDPoPProofValidator
{
    /// <summary>
    /// Validates a DPoP proof JWT from the DPoP header.
    /// Returns the JWK thumbprint (jkt) on success, allowing the token endpoint
    /// to bind access tokens to the client's public key via the <c>cnf</c> claim.
    /// </summary>
    /// <param name="dpopProof">The DPoP proof JWT from the DPoP HTTP header.</param>
    /// <param name="httpMethod">The HTTP method of the request (e.g., POST).</param>
    /// <param name="httpUri">The HTTP URI of the request (scheme + authority + path, no query/fragment).</param>
    /// <param name="expectedAccessTokenHash">
    /// When validating a DPoP proof for a protected resource request, this is the base64url-encoded
    /// SHA-256 hash of the access token. Null for token endpoint requests.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="DPoPValidationResult"/> indicating success or failure.</returns>
    Task<DPoPValidationResult> ValidateProofAsync(
        string dpopProof,
        string httpMethod,
        string httpUri,
        string? expectedAccessTokenHash,
        CancellationToken ct = default);

    /// <summary>
    /// Generates a new server nonce for the DPoP-Nonce response header.
    /// The nonce is stored server-side and must be included by the client in subsequent DPoP proofs.
    /// </summary>
    /// <returns>A base64url-encoded nonce string.</returns>
    string GenerateNonce();

    /// <summary>
    /// Validates a previously issued server nonce.
    /// </summary>
    /// <param name="nonce">The nonce value to validate.</param>
    /// <returns><c>true</c> if the nonce is valid and has not expired; otherwise <c>false</c>.</returns>
    bool ValidateNonce(string nonce);
}
