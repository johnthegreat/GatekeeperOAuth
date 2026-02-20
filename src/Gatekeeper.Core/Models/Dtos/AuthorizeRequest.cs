namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Authorization request parameters (OIDC Core §3.1.2.1).
/// </summary>
public sealed record AuthorizeRequest(
    string ResponseType,
    string ClientId,
    string? RedirectUri = null,
    string? Scope = null,
    string? State = null,
    string? Nonce = null,
    string? CodeChallenge = null,
    string? CodeChallengeMethod = null,
    string? Prompt = null,
    string? LoginHint = null
);
