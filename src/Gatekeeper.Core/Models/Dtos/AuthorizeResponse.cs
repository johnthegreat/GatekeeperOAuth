namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of an authorization request evaluation.
/// </summary>
public sealed record AuthorizeResponse(
    bool Success,
    string? Code = null,
    string? State = null,
    string? RedirectUri = null,
    bool RequiresLogin = false,
    bool RequiresConsent = false,
    IReadOnlyList<string>? RequestedScopes = null,
    string? ClientName = null,
    string? Error = null,
    string? ErrorDescription = null
);
