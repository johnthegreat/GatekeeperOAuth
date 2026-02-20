namespace Gatekeeper.Core.Interfaces;

/// <summary>
/// Implements WS-Trust Security Token Service (STS) operations including
/// Issue, Renew, Validate, and Cancel for SAML 1.1/2.0 tokens.
/// </summary>
public interface IWsTrustService
{
    /// <summary>
    /// Processes a WS-Trust RequestSecurityToken (RST) SOAP message
    /// and returns a RequestSecurityTokenResponse (RSTR).
    /// </summary>
    Task<WsTrustResponse> ProcessRequestAsync(Guid tenantId, string soapEnvelope, CancellationToken ct);

    /// <summary>
    /// Issues a security token (SAML 1.1 or 2.0) for the specified applies-to address.
    /// </summary>
    Task<WsTrustResponse> IssueTokenAsync(Guid tenantId, Guid userId, WsTrustRequest request, CancellationToken ct);

    /// <summary>
    /// Validates an existing security token.
    /// </summary>
    Task<WsTrustResponse> ValidateTokenAsync(Guid tenantId, string tokenXml, string tokenType, CancellationToken ct);

    /// <summary>
    /// Cancels (revokes) an existing security token.
    /// </summary>
    Task<WsTrustResponse> CancelTokenAsync(Guid tenantId, string tokenXml, CancellationToken ct);

    /// <summary>
    /// Renews an existing security token.
    /// </summary>
    Task<WsTrustResponse> RenewTokenAsync(Guid tenantId, Guid userId, string tokenXml, string tokenType, CancellationToken ct);
}

/// <summary>WS-Trust RST request model.</summary>
public sealed record WsTrustRequest(
    string RequestType,
    string? AppliesTo,
    string? TokenType,
    string? KeyType,
    string? OnBehalfOf,
    string? ActAs);

/// <summary>WS-Trust RSTR response model.</summary>
public sealed record WsTrustResponse(
    bool Success,
    string? ResponseXml,
    string? TokenXml,
    string? TokenType,
    DateTimeOffset? Created,
    DateTimeOffset? Expires,
    string? Error);
