namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Standardized claims mapped from external identity providers.
/// </summary>
/// <param name="Subject">User's subject identifier.</param>
/// <param name="Email">User's email address (if available).</param>
/// <param name="Name">User's display name (if available).</param>
/// <param name="AdditionalClaims">Provider-specific additional claims.</param>
public sealed record MappedClaims(
    string Subject,
    string? Email = null,
    string? Name = null,
    IDictionary<string, object>? AdditionalClaims = null
);
