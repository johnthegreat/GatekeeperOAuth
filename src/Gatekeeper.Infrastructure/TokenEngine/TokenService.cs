using System.Security.Cryptography;
using System.Text;
using Gatekeeper.Core.Constants;
using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models;
using Gatekeeper.Core.Models.Dtos;
using Gatekeeper.Infrastructure.Crypto;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using CoreTokenValidationResult = Gatekeeper.Core.Models.Dtos.TokenValidationResult;
using MsTokenValidationResult = Microsoft.IdentityModel.Tokens.TokenValidationResult;

namespace Gatekeeper.Infrastructure.TokenEngine;

/// <summary>
/// Creates, signs, and validates JWT access tokens per RFC 9068.
/// Uses ES256 as the primary signing algorithm.
/// Always checks revocation before accepting a token (fail-secure).
/// </summary>
public sealed class TokenService : ITokenService
{
    private readonly IKeyManager _keyManager;
    private readonly IKeyEncryptionService _encryption;
    private readonly ITokenRevocationStore _revocationStore;
    private readonly string _issuer;
    private readonly ILogger<TokenService> _logger;

    /// <summary>
    /// Initializes a new TokenService.
    /// </summary>
    /// <param name="keyManager">Manages signing keys (generation, rotation, retrieval).</param>
    /// <param name="encryption">Decrypts private key material for signing.</param>
    /// <param name="revocationStore">Checks whether tokens have been revoked.</param>
    /// <param name="issuer">The OAuth issuer identifier (iss claim).</param>
    /// <param name="logger">Structured logger.</param>
    public TokenService(
        IKeyManager keyManager,
        IKeyEncryptionService encryption,
        ITokenRevocationStore revocationStore,
        string issuer,
        ILogger<TokenService> logger)
    {
        _keyManager = keyManager;
        _encryption = encryption;
        _revocationStore = revocationStore;
        _issuer = issuer;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<string> CreateAccessTokenAsync(
        string subject,
        string clientId,
        IEnumerable<string> scopes,
        IReadOnlyDictionary<string, object>? additionalClaims,
        int lifetimeSeconds,
        CancellationToken ct)
    {
        SigningKey signingKey = await _keyManager.GetActiveSigningKeyAsync(
            SigningAlgorithm.ES256, ct);

        byte[] privateKeyBytes = _encryption.Decrypt(signingKey.EncryptedPrivateKey);
        try
        {
            SecurityKey securityKey = CreateSecurityKey(signingKey.Algorithm, privateKeyBytes);
            securityKey.KeyId = signingKey.KeyId;

            string jti = Guid.NewGuid().ToString("N");

            var claims = new Dictionary<string, object>
            {
                ["sub"] = subject,
                ["client_id"] = clientId,
                ["jti"] = jti,
                ["scope"] = string.Join(" ", scopes)
            };

            if (additionalClaims is not null)
            {
                foreach (var kvp in additionalClaims)
                {
                    // Don't allow overriding standard claims.
                    if (kvp.Key is "sub" or "client_id" or "jti" or "scope"
                        or "iss" or "aud" or "exp" or "iat" or "nbf")
                        continue;

                    claims[kvp.Key] = kvp.Value;
                }
            }

            var descriptor = new SecurityTokenDescriptor
            {
                TokenType = "at+jwt", // RFC 9068
                Issuer = _issuer,
                Audience = clientId,
                IssuedAt = DateTime.UtcNow,
                NotBefore = DateTime.UtcNow,
                Expires = DateTime.UtcNow.AddSeconds(lifetimeSeconds),
                SigningCredentials = new SigningCredentials(
                    securityKey, GetAlgorithmName(signingKey.Algorithm)),
                Claims = claims
            };

            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(descriptor);

            _logger.LogInformation(
                "Issued access token {Jti} for subject {Subject}, client {ClientId}, lifetime {Lifetime}s",
                jti, subject, clientId, lifetimeSeconds);

            return token;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKeyBytes);
        }
    }

    /// <inheritdoc />
    public async Task<CoreTokenValidationResult> ValidateAccessTokenAsync(
        string token, CancellationToken ct)
    {
        IReadOnlyList<SigningKey> keys = await _keyManager.GetAllActiveKeysAsync(ct);

        var signingKeys = new List<SecurityKey>(keys.Count);
        foreach (SigningKey key in keys)
        {
            var jwk = new JsonWebKey(key.PublicKey);
            signingKeys.Add(jwk);
        }

        var handler = new JsonWebTokenHandler();
        var validationParams = new TokenValidationParameters
        {
            ValidIssuer = _issuer,
            ValidateIssuer = true,
            ValidateAudience = false, // Audience validated per-endpoint by grant handlers.
            ValidateLifetime = true,
            IssuerSigningKeys = signingKeys,
            ValidTypes = ["at+jwt"],
            ClockSkew = TimeSpan.FromSeconds(30)
        };

        MsTokenValidationResult msResult = await handler.ValidateTokenAsync(token, validationParams);

        if (!msResult.IsValid)
        {
            _logger.LogDebug(
                "Token validation failed: {Error}",
                msResult.Exception?.Message ?? "Unknown error");

            return new CoreTokenValidationResult(
                false,
                Error: msResult.Exception?.Message ?? "Token validation failed");
        }

        // Always check revocation — fail-secure.
        string? jti = msResult.Claims.TryGetValue("jti", out object? jtiObj)
            ? jtiObj?.ToString()
            : null;

        if (jti is not null && await _revocationStore.IsRevokedAsync(jti, ct))
        {
            _logger.LogInformation("Token {Jti} is revoked", jti);
            return new CoreTokenValidationResult(false, Error: "Token has been revoked");
        }

        // Extract claims.
        string? sub = msResult.Claims.TryGetValue("sub", out object? subObj)
            ? subObj?.ToString()
            : null;
        string? clientId = msResult.Claims.TryGetValue("client_id", out object? cidObj)
            ? cidObj?.ToString()
            : null;
        string? scope = msResult.Claims.TryGetValue("scope", out object? scopeObj)
            ? scopeObj?.ToString()
            : null;

        IReadOnlyList<string>? scopes = scope?.Split(' ', StringSplitOptions.RemoveEmptyEntries);

        return new CoreTokenValidationResult(
            true,
            Subject: sub,
            ClientId: clientId,
            Scopes: scopes,
            Claims: new Dictionary<string, object>(msResult.Claims));
    }

    /// <inheritdoc />
    public async Task<IntrospectionResult> IntrospectTokenAsync(
        string token, CancellationToken ct)
    {
        CoreTokenValidationResult validation = await ValidateAccessTokenAsync(token, ct);

        if (!validation.IsValid)
            return new IntrospectionResult(false);

        IDictionary<string, object>? claims = validation.Claims;

        long? exp = claims?.TryGetValue("exp", out object? expObj) == true && expObj is not null
            ? Convert.ToInt64(expObj)
            : null;

        long? iat = claims?.TryGetValue("iat", out object? iatObj) == true && iatObj is not null
            ? Convert.ToInt64(iatObj)
            : null;

        string? jti = claims?.TryGetValue("jti", out object? jtiObj) == true
            ? jtiObj?.ToString()
            : null;

        string? aud = claims?.TryGetValue("aud", out object? audObj) == true
            ? audObj?.ToString()
            : null;

        string? scope = validation.Scopes is not null
            ? string.Join(" ", validation.Scopes)
            : null;

        // Detect DPoP-bound tokens via the cnf claim (RFC 9449 §6.1)
        // and certificate-bound tokens via cnf.x5t#S256 (RFC 8705 §3.1).
        string? cnfJkt = null;
        string? cnfX5tS256 = null;
        if (claims?.TryGetValue("cnf", out object? cnfObj) == true && cnfObj is not null)
        {
            // The cnf claim may be a JSON string or a deserialized object.
            if (cnfObj is System.Text.Json.JsonElement cnfElement)
            {
                if (cnfElement.TryGetProperty("jkt", out System.Text.Json.JsonElement jktElement))
                    cnfJkt = jktElement.GetString();
                if (cnfElement.TryGetProperty("x5t#S256", out System.Text.Json.JsonElement x5tElement))
                    cnfX5tS256 = x5tElement.GetString();
            }
            else if (cnfObj is string cnfString)
            {
                try
                {
                    using System.Text.Json.JsonDocument cnfDoc = System.Text.Json.JsonDocument.Parse(cnfString);
                    if (cnfDoc.RootElement.TryGetProperty("jkt", out System.Text.Json.JsonElement jkt))
                        cnfJkt = jkt.GetString();
                    if (cnfDoc.RootElement.TryGetProperty("x5t#S256", out System.Text.Json.JsonElement x5t))
                        cnfX5tS256 = x5t.GetString();
                }
                catch
                {
                    // Not valid JSON — ignore.
                }
            }
        }

        string tokenType = cnfJkt is not null ? "DPoP" : "Bearer";

        return new IntrospectionResult(
            Active: true,
            Sub: validation.Subject,
            ClientId: validation.ClientId,
            Scope: scope,
            TokenType: tokenType,
            Exp: exp,
            Iat: iat,
            Iss: _issuer,
            Aud: aud,
            Jti: jti,
            CnfJkt: cnfJkt,
            CnfX5tS256: cnfX5tS256);
    }

    /// <inheritdoc />
    public async Task<string> CreateIdTokenAsync(
        string subject, string clientId, IEnumerable<string> scopes,
        string? nonce, string? accessToken, DateTimeOffset authTime,
        IReadOnlyDictionary<string, object>? additionalClaims,
        int lifetimeSeconds, CancellationToken ct)
    {
        SigningKey signingKey = await _keyManager.GetActiveSigningKeyAsync(
            SigningAlgorithm.ES256, ct);

        byte[] privateKeyBytes = _encryption.Decrypt(signingKey.EncryptedPrivateKey);
        try
        {
            SecurityKey securityKey = CreateSecurityKey(signingKey.Algorithm, privateKeyBytes);
            securityKey.KeyId = signingKey.KeyId;

            var claims = new Dictionary<string, object>
            {
                ["sub"] = subject,
                ["auth_time"] = authTime.ToUnixTimeSeconds()
            };

            if (nonce is not null)
                claims["nonce"] = nonce;

            // at_hash: left half of SHA-256 of access token, Base64URL-encoded (OIDC Core §3.1.3.6)
            if (accessToken is not null)
            {
                byte[] hash = SHA256.HashData(Encoding.ASCII.GetBytes(accessToken));
                byte[] leftHalf = hash[..(hash.Length / 2)];
                claims["at_hash"] = Base64UrlHelper.Encode(leftHalf);
            }

            if (additionalClaims is not null)
            {
                foreach (var kvp in additionalClaims)
                {
                    if (kvp.Key is "sub" or "iss" or "aud" or "exp" or "iat" or "nbf"
                        or "auth_time" or "nonce" or "at_hash")
                        continue;

                    claims[kvp.Key] = kvp.Value;
                }
            }

            var descriptor = new SecurityTokenDescriptor
            {
                Issuer = _issuer,
                Audience = clientId,
                IssuedAt = DateTime.UtcNow,
                NotBefore = DateTime.UtcNow,
                Expires = DateTime.UtcNow.AddSeconds(lifetimeSeconds),
                SigningCredentials = new SigningCredentials(
                    securityKey, GetAlgorithmName(signingKey.Algorithm)),
                Claims = claims
            };

            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(descriptor);

            _logger.LogInformation(
                "Issued ID token for subject {Subject}, client {ClientId}",
                subject, clientId);

            return token;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKeyBytes);
        }
    }

    /// <inheritdoc />
    public string CreateRefreshToken()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(32);
        return Base64UrlHelper.Encode(bytes);
    }

    // ── Private helpers ────────────────────────────────────────────

    private static SecurityKey CreateSecurityKey(
        SigningAlgorithm algorithm, byte[] privateKeyBytes)
    {
        switch (algorithm)
        {
            case SigningAlgorithm.ES256:
            {
                ECDsa ecdsa = ECDsa.Create();
                ecdsa.ImportPkcs8PrivateKey(privateKeyBytes, out _);
                return new ECDsaSecurityKey(ecdsa);
            }

            case SigningAlgorithm.RS256:
            {
                RSA rsa = RSA.Create();
                rsa.ImportPkcs8PrivateKey(privateKeyBytes, out _);
                return new RsaSecurityKey(rsa);
            }

            default:
                throw new ArgumentOutOfRangeException(
                    nameof(algorithm), algorithm, "Unsupported signing algorithm.");
        }
    }

    private static string GetAlgorithmName(SigningAlgorithm algorithm) =>
        algorithm switch
        {
            SigningAlgorithm.ES256 => SecurityAlgorithms.EcdsaSha256,
            SigningAlgorithm.RS256 => SecurityAlgorithms.RsaSha256,
            _ => throw new ArgumentOutOfRangeException(
                nameof(algorithm), algorithm, "Unsupported signing algorithm.")
        };
}
