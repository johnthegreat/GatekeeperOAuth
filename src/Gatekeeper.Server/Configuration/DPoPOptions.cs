namespace Gatekeeper.Server.Configuration;

/// <summary>
/// Configuration options for DPoP (Demonstrating Proof of Possession) per RFC 9449.
/// Bound from the "GATEKEEPER:DPoP" configuration section.
/// </summary>
public sealed class DPoPOptions
{
    /// <summary>Configuration section name for binding.</summary>
    public const string SectionName = "GATEKEEPER:DPoP";

    /// <summary>
    /// Whether DPoP support is enabled. When enabled, the token endpoint will accept
    /// and validate DPoP proof JWTs and issue sender-constrained tokens.
    /// Default: <c>true</c>.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Lifetime of server-issued DPoP nonces in seconds.
    /// Nonces older than this value will be rejected, requiring the client to obtain a new one.
    /// Default: 600 (10 minutes).
    /// </summary>
    public int NonceLifetimeSeconds { get; set; } = 600;

    /// <summary>
    /// Maximum acceptable age of a DPoP proof's <c>iat</c> (issued-at) claim in seconds.
    /// Proofs with an <c>iat</c> older than this window are rejected to prevent replay attacks.
    /// Default: 5 seconds.
    /// </summary>
    public int ProofMaxAgeSeconds { get; set; } = 5;

    /// <summary>
    /// Signing algorithms allowed in DPoP proof JWTs.
    /// Must be asymmetric algorithms; "none" is never permitted.
    /// Default: ["ES256", "RS256"].
    /// </summary>
    public string[] AllowedSigningAlgorithms { get; set; } = ["ES256", "RS256"];

    /// <summary>
    /// When <c>true</c>, the server always challenges with a <c>DPoP-Nonce</c> response header,
    /// requiring clients to include a server-provided nonce in every DPoP proof.
    /// When <c>false</c>, nonces are optional but validated if present.
    /// Default: <c>false</c>.
    /// </summary>
    public bool RequireNonce { get; set; } = false;
}
