namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of JWT access token validation.
/// </summary>
/// <param name="IsValid">Whether the token is valid.</param>
/// <param name="Subject">Token subject (user or client ID).</param>
/// <param name="ClientId">Client ID from the token.</param>
/// <param name="Scopes">List of scopes in the token.</param>
/// <param name="Claims">All claims from the token.</param>
/// <param name="Error">Error description (if invalid).</param>
public sealed record TokenValidationResult(
    bool IsValid,
    string? Subject = null,
    string? ClientId = null,
    IReadOnlyList<string>? Scopes = null,
    IDictionary<string, object>? Claims = null,
    string? Error = null
);
