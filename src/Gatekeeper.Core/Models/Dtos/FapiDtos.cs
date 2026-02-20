using Gatekeeper.Core.Constants;

namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of a FAPI profile enforcement check.
/// </summary>
public sealed record FapiEnforcementResult(
    bool IsValid,
    string? Error = null,
    string? ErrorDescription = null)
{
    /// <summary>Successful enforcement — no violations.</summary>
    public static FapiEnforcementResult Success() => new(true);

    /// <summary>Failed enforcement — violation detected.</summary>
    public static FapiEnforcementResult Fail(string error, string description) =>
        new(false, error, description);
}

/// <summary>
/// Context provided to FAPI enforcers for authorize request validation.
/// </summary>
public sealed record FapiAuthorizeContext(
    string? ResponseType,
    string? CodeChallenge,
    string? CodeChallengeMethod,
    string? State,
    string? Nonce,
    string? RequestUri,
    string? RequestObject,
    bool HasDPoPProof,
    bool HasClientCertificate);

/// <summary>
/// Context provided to FAPI enforcers for token request validation.
/// </summary>
public sealed record FapiTokenContext(
    string GrantType,
    string? TokenEndpointAuthMethod,
    bool HasDPoPProof,
    bool HasClientCertificate,
    string? DPoPJkt);

/// <summary>
/// Context provided to FAPI enforcers for CIBA request validation.
/// </summary>
public sealed record FapiCibaContext(
    string? BindingMessage,
    string? TokenDeliveryMode,
    string? TokenEndpointAuthMethod,
    bool IsSignedRequest);

/// <summary>
/// DTO for FAPI profile configuration on a client.
/// </summary>
public sealed record FapiClientConfigDto
{
    /// <summary>The FAPI profile assigned to this client.</summary>
    public FapiProfile FapiProfile { get; init; }
}
