namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Context passed through custom authentication flow steps.
/// </summary>
public sealed record AuthFlowContext(
    Guid? UserId,
    string ClientId,
    IReadOnlyList<string> Scopes,
    IDictionary<string, string> Parameters,
    IDictionary<string, object> Claims
);
