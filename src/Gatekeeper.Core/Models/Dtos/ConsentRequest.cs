namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Consent grant request (user approves scopes for a client).
/// </summary>
public sealed record ConsentRequest(
    string SessionToken,
    IReadOnlyList<string> GrantedScopes
);
