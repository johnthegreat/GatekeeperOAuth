using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Validates cryptographic operations against FIPS 140-2 approved algorithms.
/// </summary>
public interface IFipsValidator
{
    /// <summary>Whether FIPS 140-2 mode is currently enabled.</summary>
    bool IsFipsModeEnabled { get; }

    /// <summary>Validates that a signing algorithm is FIPS 140-2 compliant.</summary>
    FipsValidationResult ValidateSigningAlgorithm(SigningAlgorithm algorithm);

    /// <summary>Validates that an RSA key size meets FIPS 140-2 requirements (>= 2048).</summary>
    FipsValidationResult ValidateRsaKeySize(int keySizeBits);

    /// <summary>Validates that a hash algorithm is FIPS 140-2 approved.</summary>
    FipsValidationResult ValidateHashAlgorithm(string algorithmName);

    /// <summary>Validates that an encryption algorithm is FIPS 140-2 approved.</summary>
    FipsValidationResult ValidateEncryptionAlgorithm(string algorithmName);
}

/// <summary>
/// Result of a FIPS 140-2 validation check.
/// </summary>
public sealed record FipsValidationResult(bool IsCompliant, string? Reason = null)
{
    public static FipsValidationResult Compliant() => new(true);
    public static FipsValidationResult NonCompliant(string reason) => new(false, reason);
}
