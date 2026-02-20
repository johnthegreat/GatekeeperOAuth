using Gatekeeper.Core.Interfaces;
using Gatekeeper.Core.Models.Dtos;

namespace Gatekeeper.Infrastructure.Federation;

/// <summary>
/// Claim mapper for Google OIDC provider (accounts.google.com).
/// Maps Google's id_token claims to Gatekeeper's internal user model.
/// </summary>
public sealed class GoogleMapper : IClaimMapper
{
    public string ProviderName => "google";

    public MappedClaims MapClaims(IDictionary<string, object> rawClaims)
    {
        // Google id_token claims: sub, email, email_verified, name, given_name, family_name, picture, locale
        string subject = ExtractString(rawClaims, "sub") ?? string.Empty;
        string? email = ExtractString(rawClaims, "email");
        string? name = ExtractString(rawClaims, "name");

        var additional = new Dictionary<string, object>();

        if (rawClaims.TryGetValue("email_verified", out object? verified) && verified is not null)
            additional["email_verified"] = verified;

        if (rawClaims.TryGetValue("given_name", out object? givenName) && givenName is not null)
            additional["given_name"] = givenName;

        if (rawClaims.TryGetValue("family_name", out object? familyName) && familyName is not null)
            additional["family_name"] = familyName;

        if (rawClaims.TryGetValue("picture", out object? picture) && picture is not null)
            additional["picture"] = picture;

        if (rawClaims.TryGetValue("locale", out object? locale) && locale is not null)
            additional["locale"] = locale;

        return new MappedClaims(
            Subject: subject,
            Email: email,
            Name: name,
            AdditionalClaims: additional.Count > 0 ? additional : null);
    }

    private static string? ExtractString(IDictionary<string, object> claims, string key)
    {
        return claims.TryGetValue(key, out object? value) ? value?.ToString() : null;
    }
}
