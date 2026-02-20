namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Per-client JWE configuration specifying which algorithms to use for encrypting
/// tokens and responses issued to the client, per OIDC Registration §2 and RFC 7516.
/// </summary>
/// <param name="IdTokenEncryptedResponseAlg">
/// JWE key management algorithm for ID token encryption (e.g., "RSA-OAEP").
/// Null means no ID token encryption.
/// </param>
/// <param name="IdTokenEncryptedResponseEnc">
/// JWE content encryption algorithm for ID tokens (e.g., "A256GCM").
/// Defaults to server-configured default when alg is set but enc is null.
/// </param>
/// <param name="AccessTokenEncryptedResponseAlg">
/// JWE key management algorithm for access token encryption.
/// Null means no access token encryption.
/// </param>
/// <param name="AccessTokenEncryptedResponseEnc">
/// JWE content encryption algorithm for access tokens.
/// </param>
/// <param name="UserinfoEncryptedResponseAlg">
/// JWE key management algorithm for userinfo response encryption.
/// Null means no userinfo encryption.
/// </param>
/// <param name="UserinfoEncryptedResponseEnc">
/// JWE content encryption algorithm for userinfo responses.
/// </param>
/// <param name="RequestObjectEncryptionAlg">
/// JWE key management algorithm for request object encryption.
/// Null means no request object encryption.
/// </param>
/// <param name="RequestObjectEncryptionEnc">
/// JWE content encryption algorithm for request objects.
/// </param>
/// <param name="EncryptionJwksUri">
/// URI of the client's JWKS endpoint for retrieving encryption keys.
/// Takes precedence over inline <paramref name="EncryptionJwks"/>.
/// </param>
/// <param name="EncryptionJwks">
/// Inline JSON Web Key Set containing the client's encryption public keys.
/// Used when <paramref name="EncryptionJwksUri"/> is not set.
/// </param>
public sealed record JweClientOptions(
    string? IdTokenEncryptedResponseAlg,
    string? IdTokenEncryptedResponseEnc,
    string? AccessTokenEncryptedResponseAlg,
    string? AccessTokenEncryptedResponseEnc,
    string? UserinfoEncryptedResponseAlg,
    string? UserinfoEncryptedResponseEnc,
    string? RequestObjectEncryptionAlg,
    string? RequestObjectEncryptionEnc,
    string? EncryptionJwksUri,
    string? EncryptionJwks);
