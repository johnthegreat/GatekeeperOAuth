using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Gatekeeper.Infrastructure.Crypto;

/// <summary>
/// PKCE verification per RFC 7636.
/// </summary>
internal static partial class PkceVerifier
{
    /// <summary>
    /// Verifies a code_verifier against a code_challenge using the specified method.
    /// </summary>
    public static bool Verify(string codeVerifier, string codeChallenge, string codeChallengeMethod)
    {
        if (string.IsNullOrEmpty(codeVerifier) || string.IsNullOrEmpty(codeChallenge))
            return false;

        if (!IsValidVerifier(codeVerifier))
            return false;

        return codeChallengeMethod?.ToUpperInvariant() switch
        {
            "S256" => VerifyS256(codeVerifier, codeChallenge),
            "PLAIN" => VerifyPlain(codeVerifier, codeChallenge),
            _ => false
        };
    }

    /// <summary>
    /// Validates that a code_verifier meets RFC 7636 §4.1 requirements:
    /// 43-128 characters, only [A-Za-z0-9\-._~].
    /// </summary>
    public static bool IsValidVerifier(string codeVerifier)
    {
        if (codeVerifier.Length < 43 || codeVerifier.Length > 128)
            return false;

        return VerifierRegex().IsMatch(codeVerifier);
    }

    private static bool VerifyS256(string codeVerifier, string codeChallenge)
    {
        byte[] hash = SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier));
        string computed = Base64UrlHelper.Encode(hash);

        byte[] computedBytes = Encoding.UTF8.GetBytes(computed);
        byte[] challengeBytes = Encoding.UTF8.GetBytes(codeChallenge);

        return CryptographicOperations.FixedTimeEquals(computedBytes, challengeBytes);
    }

    private static bool VerifyPlain(string codeVerifier, string codeChallenge)
    {
        byte[] verifierBytes = Encoding.UTF8.GetBytes(codeVerifier);
        byte[] challengeBytes = Encoding.UTF8.GetBytes(codeChallenge);

        return CryptographicOperations.FixedTimeEquals(verifierBytes, challengeBytes);
    }

    [GeneratedRegex(@"^[A-Za-z0-9\-._~]+$")]
    private static partial Regex VerifierRegex();
}
