using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Microsoft.Extensions.Logging;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Validates cryptographic operations against FIPS 140-2 approved algorithms.
/// When FIPS mode is enabled, only the following are permitted:
/// - RSA >= 2048 bits
/// - ECDSA P-256 / P-384
/// - AES-128 / AES-256
/// - SHA-256 / SHA-384 / SHA-512
/// </summary>
public sealed class FipsValidator : IFipsValidator
{
    private static readonly HashSet<string> FipsApprovedHashAlgorithms = new(StringComparer.OrdinalIgnoreCase)
    {
        "SHA256", "SHA-256", "SHA384", "SHA-384", "SHA512", "SHA-512"
    };

    private static readonly HashSet<string> FipsApprovedEncryptionAlgorithms = new(StringComparer.OrdinalIgnoreCase)
    {
        "AES", "AES-128", "AES-256", "AES-128-GCM", "AES-256-GCM",
        "AES-128-CBC", "AES-256-CBC"
    };

    private readonly ILogger<FipsValidator> _logger;

    public FipsValidator(bool fipsModeEnabled, ILogger<FipsValidator> logger)
    {
        IsFipsModeEnabled = fipsModeEnabled;
        _logger = logger;

        if (fipsModeEnabled)
            _logger.LogWarning("FIPS 140-2 mode is ENABLED. Non-compliant algorithms will be rejected.");
    }

    /// <inheritdoc />
    public bool IsFipsModeEnabled { get; }

    /// <inheritdoc />
    public FipsValidationResult ValidateSigningAlgorithm(SigningAlgorithm algorithm)
    {
        if (!IsFipsModeEnabled)
            return FipsValidationResult.Compliant();

        return algorithm switch
        {
            SigningAlgorithm.ES256 => FipsValidationResult.Compliant(), // ECDSA P-256
            SigningAlgorithm.RS256 => FipsValidationResult.Compliant(), // RSA-2048 + SHA-256
            _ => Reject($"Signing algorithm '{algorithm}' is not FIPS 140-2 approved.")
        };
    }

    /// <inheritdoc />
    public FipsValidationResult ValidateRsaKeySize(int keySizeBits)
    {
        if (!IsFipsModeEnabled)
            return FipsValidationResult.Compliant();

        if (keySizeBits < 2048)
            return Reject($"RSA key size {keySizeBits} bits is below FIPS 140-2 minimum of 2048 bits.");

        return FipsValidationResult.Compliant();
    }

    /// <inheritdoc />
    public FipsValidationResult ValidateHashAlgorithm(string algorithmName)
    {
        if (!IsFipsModeEnabled)
            return FipsValidationResult.Compliant();

        if (FipsApprovedHashAlgorithms.Contains(algorithmName))
            return FipsValidationResult.Compliant();

        return Reject($"Hash algorithm '{algorithmName}' is not FIPS 140-2 approved. Use SHA-256, SHA-384, or SHA-512.");
    }

    /// <inheritdoc />
    public FipsValidationResult ValidateEncryptionAlgorithm(string algorithmName)
    {
        if (!IsFipsModeEnabled)
            return FipsValidationResult.Compliant();

        if (FipsApprovedEncryptionAlgorithms.Contains(algorithmName))
            return FipsValidationResult.Compliant();

        return Reject($"Encryption algorithm '{algorithmName}' is not FIPS 140-2 approved. Use AES-128 or AES-256.");
    }

    private FipsValidationResult Reject(string reason)
    {
        _logger.LogWarning("FIPS 140-2 violation: {Reason}", reason);
        return FipsValidationResult.NonCompliant(reason);
    }
}
