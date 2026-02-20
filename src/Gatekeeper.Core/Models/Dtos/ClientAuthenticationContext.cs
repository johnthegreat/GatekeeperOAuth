namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Abstraction over HTTP request data needed for client authentication.
/// Avoids coupling Core to ASP.NET Core's HttpContext.
/// </summary>
public sealed record ClientAuthenticationContext(
    IReadOnlyDictionary<string, string> Headers,
    IReadOnlyDictionary<string, string> FormParameters
);
