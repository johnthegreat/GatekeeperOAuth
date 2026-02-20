using System.Collections.Concurrent;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Gatekeeper.Infrastructure.Security;

/// <summary>
/// Validates DPoP (Demonstrating Proof of Possession) proof JWTs per RFC 9449 §4.
/// Verifies proof structure, signature, binding claims, replay protection, and nonce validity.
/// </summary>
/// <remarks>
/// TODO:REDIS — Replace in-memory JTI replay store with Redis for multi-instance deployments.
/// </remarks>
public sealed class DPoPProofValidator : IDPoPProofValidator
{
    private readonly DPoPNonceStore _nonceStore;
    private readonly DPoPProofValidatorOptions _options;
    private readonly ILogger<DPoPProofValidator> _logger;

    /// <summary>
    /// In-memory JTI replay detection store. Maps JTI → expiry time.
    /// </summary>
    private readonly ConcurrentDictionary<string, DateTimeOffset> _jtiStore = new();

    private int _cleanupCounter;

    /// <summary>
    /// Initializes a new instance of <see cref="DPoPProofValidator"/>.
    /// </summary>
    /// <param name="nonceStore">The nonce store for server-nonce validation.</param>
    /// <param name="options">DPoP configuration options.</param>
    /// <param name="logger">Logger instance.</param>
    public DPoPProofValidator(
        DPoPNonceStore nonceStore,
        IOptions<DPoPProofValidatorOptions> options,
        ILogger<DPoPProofValidator> logger)
    {
        _nonceStore = nonceStore;
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<DPoPValidationResult> ValidateProofAsync(
        string dpopProof,
        string httpMethod,
        string httpUri,
        string? expectedAccessTokenHash,
        CancellationToken ct = default)
    {
        // Step 1: Parse the DPoP proof as a JWT without signature validation first
        // to extract the JWK from the header.
        JsonWebTokenHandler tokenHandler = new();
        JsonWebToken? jwt;

        try
        {
            jwt = tokenHandler.ReadJsonWebToken(dpopProof);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to parse DPoP proof JWT");
            return InvalidResult("invalid_dpop_proof", "The DPoP proof is not a valid JWT.");
        }

        // Step 2: Verify JWT header constraints per RFC 9449 §4.3.
        // 2a: typ must be "dpop+jwt"
        if (!string.Equals(jwt.Typ, "dpop+jwt", StringComparison.OrdinalIgnoreCase))
        {
            _logger.LogWarning("DPoP proof has invalid typ: {Typ}", jwt.Typ);
            return InvalidResult("invalid_dpop_proof", "The DPoP proof typ header must be 'dpop+jwt'.");
        }

        // 2b: alg must be in AllowedSigningAlgorithms and NOT "none"
        string algorithm = jwt.Alg;
        if (string.IsNullOrEmpty(algorithm) ||
            string.Equals(algorithm, "none", StringComparison.OrdinalIgnoreCase))
        {
            _logger.LogWarning("DPoP proof uses disallowed algorithm: {Alg}", algorithm);
            return InvalidResult("invalid_dpop_proof", "The DPoP proof must use a supported asymmetric signing algorithm.");
        }

        if (!_options.AllowedSigningAlgorithms.Contains(algorithm, StringComparer.OrdinalIgnoreCase))
        {
            _logger.LogWarning("DPoP proof uses unsupported algorithm: {Alg}", algorithm);
            return InvalidResult("invalid_dpop_proof", $"The DPoP proof algorithm '{algorithm}' is not supported. Supported: {string.Join(", ", _options.AllowedSigningAlgorithms)}.");
        }

        // 2c: jwk header must be present
        string? jwkHeaderJson = GetJwkHeaderValue(jwt);
        if (string.IsNullOrEmpty(jwkHeaderJson))
        {
            _logger.LogWarning("DPoP proof is missing the jwk header parameter");
            return InvalidResult("invalid_dpop_proof", "The DPoP proof must contain a 'jwk' header parameter with the public key.");
        }

        // 2d: jwk must NOT contain private key material
        JsonWebKey jwk;
        try
        {
            jwk = new JsonWebKey(jwkHeaderJson);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to parse JWK from DPoP proof header");
            return InvalidResult("invalid_dpop_proof", "The 'jwk' header parameter contains an invalid key.");
        }

        if (ContainsPrivateKeyMaterial(jwk))
        {
            _logger.LogWarning("DPoP proof jwk header contains private key material");
            return InvalidResult("invalid_dpop_proof", "The 'jwk' header parameter must not contain private key material.");
        }

        // Step 3: Verify JWT signature using the embedded public key.
        SecurityKey securityKey;
        try
        {
            securityKey = ResolveSecurityKey(jwk);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to resolve security key from DPoP proof JWK");
            return InvalidResult("invalid_dpop_proof", "The public key in the DPoP proof could not be resolved.");
        }

        TokenValidationParameters validationParameters = new()
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false, // We validate iat manually for tighter control.
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = securityKey,
            ValidAlgorithms = _options.AllowedSigningAlgorithms,
            RequireSignedTokens = true,
        };

        Microsoft.IdentityModel.Tokens.TokenValidationResult validationResult = await tokenHandler.ValidateTokenAsync(dpopProof, validationParameters);

        if (!validationResult.IsValid)
        {
            _logger.LogWarning("DPoP proof signature validation failed: {Error}", validationResult.Exception?.Message);
            return InvalidResult("invalid_dpop_proof", "The DPoP proof signature is invalid.");
        }

        // Step 4: Verify JWT payload claims per RFC 9449 §4.3.
        // 4a: jti must be present and unique (replay detection).
        if (!jwt.TryGetPayloadValue<string>("jti", out string? jti) || string.IsNullOrEmpty(jti))
        {
            _logger.LogWarning("DPoP proof is missing the jti claim");
            return InvalidResult("invalid_dpop_proof", "The DPoP proof must contain a 'jti' claim.");
        }

        // Check for JTI replay.
        DateTimeOffset jtiExpiry = DateTimeOffset.UtcNow.AddSeconds(_options.ProofMaxAgeSeconds * 2 + 30);
        if (!_jtiStore.TryAdd(jti, jtiExpiry))
        {
            _logger.LogWarning("DPoP proof JTI replay detected: {Jti}", jti);
            return InvalidResult("invalid_dpop_proof", "The DPoP proof jti has already been used (replay detected).");
        }

        // Opportunistic cleanup of expired JTIs every ~200 validations.
        if (Interlocked.Increment(ref _cleanupCounter) % 200 == 0)
        {
            CleanupExpiredJtis();
        }

        // 4b: htm must match the expected HTTP method (case-insensitive).
        if (!jwt.TryGetPayloadValue<string>("htm", out string? htm) || string.IsNullOrEmpty(htm))
        {
            _logger.LogWarning("DPoP proof is missing the htm claim");
            return InvalidResult("invalid_dpop_proof", "The DPoP proof must contain an 'htm' claim.");
        }

        if (!string.Equals(htm, httpMethod, StringComparison.OrdinalIgnoreCase))
        {
            _logger.LogWarning("DPoP proof htm mismatch: expected {Expected}, got {Actual}", httpMethod, htm);
            return InvalidResult("invalid_dpop_proof", "The DPoP proof 'htm' claim does not match the HTTP method.");
        }

        // 4c: htu must match the expected HTTP URI (scheme + authority + path, no query/fragment).
        if (!jwt.TryGetPayloadValue<string>("htu", out string? htu) || string.IsNullOrEmpty(htu))
        {
            _logger.LogWarning("DPoP proof is missing the htu claim");
            return InvalidResult("invalid_dpop_proof", "The DPoP proof must contain an 'htu' claim.");
        }

        if (!CompareUris(htu, httpUri))
        {
            _logger.LogWarning("DPoP proof htu mismatch: expected {Expected}, got {Actual}", httpUri, htu);
            return InvalidResult("invalid_dpop_proof", "The DPoP proof 'htu' claim does not match the request URI.");
        }

        // 4d: iat must be within ProofMaxAgeSeconds of current time.
        if (!jwt.TryGetPayloadValue<long>("iat", out long iatUnix))
        {
            _logger.LogWarning("DPoP proof is missing the iat claim");
            return InvalidResult("invalid_dpop_proof", "The DPoP proof must contain an 'iat' claim.");
        }

        DateTimeOffset iat = DateTimeOffset.FromUnixTimeSeconds(iatUnix);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        TimeSpan maxAge = TimeSpan.FromSeconds(_options.ProofMaxAgeSeconds);

        if (iat > now.Add(maxAge) || iat < now.Subtract(maxAge))
        {
            _logger.LogWarning("DPoP proof iat is outside acceptable window: iat={Iat}, now={Now}, maxAge={MaxAge}s",
                iat, now, _options.ProofMaxAgeSeconds);
            return InvalidResult("invalid_dpop_proof", "The DPoP proof 'iat' claim is outside the acceptable time window.");
        }

        // 4e: If nonce claim is present, validate it via the nonce store.
        if (jwt.TryGetPayloadValue<string>("nonce", out string? nonceClaim) && !string.IsNullOrEmpty(nonceClaim))
        {
            if (!_nonceStore.ValidateNonce(nonceClaim))
            {
                _logger.LogWarning("DPoP proof contains an invalid or expired nonce");
                return new DPoPValidationResult(
                    IsValid: false,
                    Error: "use_dpop_nonce",
                    ErrorDescription: "The DPoP nonce is invalid or expired. Use the server-provided DPoP-Nonce.",
                    RequiresNonce: true);
            }
        }
        else if (_options.RequireNonce)
        {
            // Server requires nonce but client didn't provide one — challenge with nonce.
            _logger.LogInformation("DPoP proof missing required nonce; issuing nonce challenge");
            return new DPoPValidationResult(
                IsValid: false,
                Error: "use_dpop_nonce",
                ErrorDescription: "The server requires a DPoP nonce. Use the DPoP-Nonce header value in your proof.",
                RequiresNonce: true);
        }

        // 4f: If ath (access token hash) is present and expectedAccessTokenHash provided, verify match.
        if (jwt.TryGetPayloadValue<string>("ath", out string? ath) && !string.IsNullOrEmpty(ath))
        {
            if (!string.IsNullOrEmpty(expectedAccessTokenHash))
            {
                if (!string.Equals(ath, expectedAccessTokenHash, StringComparison.Ordinal))
                {
                    _logger.LogWarning("DPoP proof ath mismatch");
                    return InvalidResult("invalid_dpop_proof", "The DPoP proof 'ath' claim does not match the access token hash.");
                }
            }
        }
        else if (!string.IsNullOrEmpty(expectedAccessTokenHash))
        {
            _logger.LogWarning("DPoP proof is missing ath claim for resource server request");
            return InvalidResult("invalid_dpop_proof", "The DPoP proof must contain an 'ath' claim when used with an access token.");
        }

        // Step 5: Compute JWK thumbprint per RFC 7638.
        string jwkThumbprint = ComputeJwkThumbprint(jwk);

        _logger.LogInformation("DPoP proof validated successfully, jkt={JwkThumbprint}", jwkThumbprint);

        return new DPoPValidationResult(
            IsValid: true,
            JwkThumbprint: jwkThumbprint);
    }

    /// <inheritdoc />
    public string GenerateNonce()
    {
        return _nonceStore.GenerateNonce();
    }

    /// <inheritdoc />
    public bool ValidateNonce(string nonce)
    {
        return _nonceStore.ValidateNonce(nonce);
    }

    // ── Private helpers ────────────────────────────────────────────

    /// <summary>
    /// Extracts the "jwk" header parameter JSON string from a <see cref="JsonWebToken"/>.
    /// </summary>
    private static string? GetJwkHeaderValue(JsonWebToken jwt)
    {
        try
        {
            // The jwk header is accessible via the token's header
            if (jwt.TryGetHeaderValue<JsonElement>("jwk", out JsonElement jwkElement))
            {
                return jwkElement.GetRawText();
            }
        }
        catch
        {
            // Fall through to return null.
        }

        return null;
    }

    /// <summary>
    /// Checks whether a JWK contains private key material (d, p, q, dp, dq, qi, k parameters).
    /// </summary>
    private static bool ContainsPrivateKeyMaterial(JsonWebKey jwk)
    {
        // EC private key parameter
        if (!string.IsNullOrEmpty(jwk.D))
            return true;

        // RSA private key parameters
        if (!string.IsNullOrEmpty(jwk.P))
            return true;
        if (!string.IsNullOrEmpty(jwk.Q))
            return true;
        if (!string.IsNullOrEmpty(jwk.DP))
            return true;
        if (!string.IsNullOrEmpty(jwk.DQ))
            return true;
        if (!string.IsNullOrEmpty(jwk.QI))
            return true;

        // Symmetric key parameter (not allowed in DPoP)
        if (!string.IsNullOrEmpty(jwk.K))
            return true;

        return false;
    }

    /// <summary>
    /// Resolves a <see cref="SecurityKey"/> from a <see cref="JsonWebKey"/> for signature verification.
    /// </summary>
    private static SecurityKey ResolveSecurityKey(JsonWebKey jwk)
    {
        return jwk;
    }

    /// <summary>
    /// Compares two URIs per RFC 9449 §4.3: scheme + authority + path only (no query or fragment).
    /// </summary>
    private static bool CompareUris(string proofUri, string expectedUri)
    {
        try
        {
            Uri proofUriParsed = new(proofUri, UriKind.Absolute);
            Uri expectedUriParsed = new(expectedUri, UriKind.Absolute);

            // Compare scheme (case-insensitive)
            if (!string.Equals(proofUriParsed.Scheme, expectedUriParsed.Scheme, StringComparison.OrdinalIgnoreCase))
                return false;

            // Compare authority (host + port, case-insensitive)
            if (!string.Equals(proofUriParsed.Authority, expectedUriParsed.Authority, StringComparison.OrdinalIgnoreCase))
                return false;

            // Compare path (case-sensitive per RFC 3986 §3.3)
            string proofPath = proofUriParsed.AbsolutePath.TrimEnd('/');
            string expectedPath = expectedUriParsed.AbsolutePath.TrimEnd('/');

            return string.Equals(proofPath, expectedPath, StringComparison.Ordinal);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Computes the JWK thumbprint per RFC 7638 using SHA-256.
    /// The thumbprint is computed over the lexicographically sorted required members
    /// of the JWK, producing a base64url-encoded SHA-256 hash.
    /// </summary>
    private static string ComputeJwkThumbprint(JsonWebKey jwk)
    {
        // RFC 7638 requires the canonical JSON with only the required members, sorted lexicographically.
        string canonicalJson;

        if (string.Equals(jwk.Kty, "EC", StringComparison.OrdinalIgnoreCase))
        {
            // EC key: required members are crv, kty, x, y (lexicographic order)
            canonicalJson = $"{{\"crv\":\"{jwk.Crv}\",\"kty\":\"{jwk.Kty}\",\"x\":\"{jwk.X}\",\"y\":\"{jwk.Y}\"}}";
        }
        else if (string.Equals(jwk.Kty, "RSA", StringComparison.OrdinalIgnoreCase))
        {
            // RSA key: required members are e, kty, n (lexicographic order)
            canonicalJson = $"{{\"e\":\"{jwk.E}\",\"kty\":\"{jwk.Kty}\",\"n\":\"{jwk.N}\"}}";
        }
        else if (string.Equals(jwk.Kty, "OKP", StringComparison.OrdinalIgnoreCase))
        {
            // OKP key (Ed25519, etc.): required members are crv, kty, x (lexicographic order)
            canonicalJson = $"{{\"crv\":\"{jwk.Crv}\",\"kty\":\"{jwk.Kty}\",\"x\":\"{jwk.X}\"}}";
        }
        else
        {
            throw new NotSupportedException($"Unsupported JWK key type: {jwk.Kty}");
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonicalJson));
        return Base64UrlEncode(hash);
    }

    /// <summary>
    /// Creates an error <see cref="DPoPValidationResult"/>.
    /// </summary>
    private static DPoPValidationResult InvalidResult(string error, string errorDescription)
    {
        return new DPoPValidationResult(
            IsValid: false,
            Error: error,
            ErrorDescription: errorDescription);
    }

    /// <summary>
    /// Removes expired JTIs from the replay detection store.
    /// </summary>
    private void CleanupExpiredJtis()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (var kvp in _jtiStore)
        {
            if (now > kvp.Value)
            {
                _jtiStore.TryRemove(kvp.Key, out _);
            }
        }
    }

    /// <summary>
    /// Encodes bytes as base64url (RFC 4648 §5) without padding.
    /// </summary>
    private static string Base64UrlEncode(byte[] data)
    {
        return Convert.ToBase64String(data)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }
}

/// <summary>
/// Options for <see cref="DPoPProofValidator"/>. Mapped from <c>DPoPOptions</c> at registration time.
/// This indirection keeps the Infrastructure project decoupled from Server configuration classes.
/// </summary>
public sealed class DPoPProofValidatorOptions
{
    /// <summary>
    /// Signing algorithms allowed in DPoP proof JWTs.
    /// </summary>
    public string[] AllowedSigningAlgorithms { get; set; } = ["ES256", "RS256"];

    /// <summary>
    /// Maximum acceptable age of a DPoP proof's <c>iat</c> claim in seconds.
    /// </summary>
    public int ProofMaxAgeSeconds { get; set; } = 5;

    /// <summary>
    /// Whether the server requires a nonce in every DPoP proof.
    /// </summary>
    public bool RequireNonce { get; set; } = false;
}
