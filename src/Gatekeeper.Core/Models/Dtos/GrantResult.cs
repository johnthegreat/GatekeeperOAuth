namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of an OAuth grant handler execution.
/// </summary>
/// <param name="Success">Whether the grant was successful.</param>
/// <param name="AccessToken">The issued access token (if successful).</param>
/// <param name="TokenType">Token type (typically "Bearer").</param>
/// <param name="ExpiresIn">Access token lifetime in seconds.</param>
/// <param name="RefreshToken">Refresh token (if applicable and successful).</param>
/// <param name="IdToken">OpenID Connect ID token (if applicable and successful).</param>
/// <param name="Scope">Space-delimited list of granted scopes.</param>
/// <param name="Error">RFC 6749 error code (if failed).</param>
/// <param name="ErrorDescription">Human-readable error description (if failed).</param>
public sealed record GrantResult(
    bool Success,
    string? AccessToken = null,
    string? TokenType = null,
    int? ExpiresIn = null,
    string? RefreshToken = null,
    string? IdToken = null,
    string? Scope = null,
    string? Error = null,
    string? ErrorDescription = null,
    /// <summary>RFC 9396 authorization details to include in the token response.</summary>
    IReadOnlyList<AuthorizationDetailDto>? AuthorizationDetails = null
);
