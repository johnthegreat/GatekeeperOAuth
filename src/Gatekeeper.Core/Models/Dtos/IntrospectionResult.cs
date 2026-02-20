namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of token introspection per RFC 7662.
/// </summary>
public sealed record IntrospectionResult(
    bool Active,
    string? Sub = null,
    string? ClientId = null,
    string? Scope = null,
    string? TokenType = null,
    long? Exp = null,
    long? Iat = null,
    string? Iss = null,
    string? Aud = null,
    string? Jti = null,
    /// <summary>
    /// JWK thumbprint from the <c>cnf</c> claim of a DPoP-bound token (RFC 9449 §6.1).
    /// Present only when the token was issued with a DPoP proof.
    /// </summary>
    string? CnfJkt = null,
    /// <summary>
    /// X.509 certificate SHA-256 thumbprint from the <c>cnf</c> claim of a
    /// certificate-bound token (RFC 8705 §3.1). Present only when the token
    /// was issued with mutual TLS client certificate binding.
    /// </summary>
    string? CnfX5tS256 = null
);
