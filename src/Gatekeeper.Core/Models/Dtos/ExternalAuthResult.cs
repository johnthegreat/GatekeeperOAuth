namespace Gatekeeper.Core.Models.Dtos;

/// <summary>
/// Result of external identity provider authentication.
/// </summary>
/// <param name="Success">Whether authentication succeeded.</param>
/// <param name="Subject">User's subject identifier from the provider.</param>
/// <param name="Email">User's email address (if available).</param>
/// <param name="DisplayName">User's display name (if available).</param>
/// <param name="Claims">Raw claims from the provider.</param>
/// <param name="ProviderName">Name of the identity provider.</param>
/// <param name="Error">Error description (if failed).</param>
public sealed record ExternalAuthResult(
    bool Success,
    string Subject,
    string? Email = null,
    string? DisplayName = null,
    IDictionary<string, string>? Claims = null,
    string? ProviderName = null,
    string? Error = null
);
