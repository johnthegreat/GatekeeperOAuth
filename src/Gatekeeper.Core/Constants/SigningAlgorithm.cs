namespace Gatekeeper.Core.Constants;

/// <summary>
/// JWT signing algorithm.
/// </summary>
public enum SigningAlgorithm
{
    /// <summary>ECDSA using P-256 curve and SHA-256.</summary>
    ES256,

    /// <summary>RSASSA-PKCS1-v1_5 using SHA-256.</summary>
    RS256
}
