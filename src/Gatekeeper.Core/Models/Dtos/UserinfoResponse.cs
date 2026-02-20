namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// OIDC Userinfo endpoint response (OIDC Core §5.3.2).
/// </summary>
public sealed record UserinfoResponse(
    string Sub,
    string? Name = null,
    string? Email = null,
    bool? EmailVerified = null,
    string? PreferredUsername = null,
    IDictionary<string, object>? AdditionalClaims = null
);
