using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Federation;

/// <summary>
/// Default claim mapper for standard OIDC claims.
/// Used as fallback when no provider-specific mapper is registered.
///
/// Maps standard OIDC claims (RFC 7519 / OIDC Core §5.1):
///   sub         — subject identifier
///   email       — email address
///   name        — full name (preferred)
///   given_name  — first name (fallback if name not present)
///   family_name — last name (combined with given_name as fallback)
/// </summary>
public sealed class DefaultClaimMapper : IClaimMapper
{
    public string ProviderName => "default";

    /// <inheritdoc />
    public MappedClaims MapClaims(IDictionary<string, object> rawClaims)
    {
        string subject = ExtractString(rawClaims, "sub") ?? string.Empty;
        string? email = ExtractString(rawClaims, "email");

        // Prefer "name" (full name), fall back to given_name + family_name
        string? name = ExtractString(rawClaims, "name");
        if (string.IsNullOrEmpty(name))
        {
            string? givenName = ExtractString(rawClaims, "given_name");
            string? familyName = ExtractString(rawClaims, "family_name");

            if (givenName is not null || familyName is not null)
                name = $"{givenName} {familyName}".Trim();
        }

        return new MappedClaims(
            Subject: subject,
            Email: email,
            Name: name);
    }

    private static string? ExtractString(IDictionary<string, object> claims, string key)
    {
        return claims.TryGetValue(key, out object? value) ? value?.ToString() : null;
    }
}
