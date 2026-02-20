namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of DPoP proof JWT validation per RFC 9449.
/// </summary>
/// <param name="IsValid">Whether the DPoP proof is valid.</param>
/// <param name="JwkThumbprint">
/// The JWK thumbprint (RFC 7638) of the public key from the DPoP proof.
/// Used as the <c>cnf.jkt</c> value to bind access tokens to the client key.
/// Null when validation fails.
/// </param>
/// <param name="Error">RFC 6749 error code (if validation failed).</param>
/// <param name="ErrorDescription">Human-readable error description (if validation failed).</param>
/// <param name="RequiresNonce">
/// When <c>true</c>, the server should respond with the <c>use_dpop_nonce</c> error
/// and include a <c>DPoP-Nonce</c> response header, indicating the client must retry
/// with the server-provided nonce.
/// </param>
public sealed record DPoPValidationResult(
    bool IsValid,
    string? JwkThumbprint = null,
    string? Error = null,
    string? ErrorDescription = null,
    bool RequiresNonce = false);
